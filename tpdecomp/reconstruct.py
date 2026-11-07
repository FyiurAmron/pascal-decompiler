"""EXE -> reconstructed PAS whose main block is an `asm ... end` section.

TP 7.0 has built-in assembler (`asm`); TP 5.5 does not, so for 5.5 the same code is
emitted as `inline($xx/$yy/...)` byte lists with the disassembly in comments.
"""
from __future__ import annotations

import bisect
import os
import re
import sys
import time
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import (TYPE_CHECKING, Callable, Dict, FrozenSet, Iterable, List, Optional,
                    Sequence, Set, Tuple, Union)

from .detect import Artifact, detect
from .data_layout import (gap_filler_type, gap_filler_types,
                          padding_filler_offsets)
from .disasm import (Insn, _adv_chain, _label_decl, _random_head,
                     arith_cond_text, arith_test,
                     assign_call, basm, boolean_call,
                     upcase_assign,
                     long_cond,
                     byte_add_word, byte_const_assign, byte_self_arith,
                     byte_expr_word, or_ands_chain,
                     word_sub_byte_assign, word_sub_mul_assign,
                     word_copy, byte_copy, dword_copy,
                     bytefed_cond, check_then_body, check_then_else_body,
                     close_call, goto_cond,
                     trivial_call, db_note, disassemble, if_cond_text,
                     _TAKEN_TO_SKIP,
                     long_arith_assign, long_const_assign, long_div_assign,
                     long_random_assign, long_sub_call_assign,
                     long_sub_random_assign,
                     expr_store_assign, lea_str_assign,
                     num_cond, or_chain, random_add_call, random_call,
                     random_divmod, random_rev_sub,
                     random_two_call, random_word_sink,
                     random_arith_tail, random_call_push,
                     random_cond_cmp, random_index_use,
                     randomize_call,
                     read_bare_call, read_int_call, read_str_call,
                     readln_call,
                     repeat_bool_end, repeat_bool_far_end,
                     repeat_cond_end, repeat_exit_text,
                     reset_rewrite_call, reset_rewrite_unchecked,
                     shortenable_jump,
                     str_const_assign, str_eq_cmp, str_expr_tail,
                     str_num_call, str_pair_cmp, sweep_until,
                     trivial_arg_text,
                     word_arith_assign, word_const_assign,
                     word_zero_assign,
                     writeln_call,
                     write_mixed_call, write_stmt)
from .helpers import HelperShape, UNTYPED_FILE_HELPERS, shape_offsets
from .mz import main_segment, parse_mz
from .reindent import plan as reindent_plan
from .segments import analyse_unit

if TYPE_CHECKING:
    from .extract_signatures_from_tpus import Signature
    from .tpu import SystemSymbols


@dataclass(frozen=True)
class Profile:
    """Compiler-specific facts about the generated main block (all VERIFIED on real output).

    7.0: call far SystemInit / one call far UnitInit per uses-unit
         with an initialization section / push bp / mov bp,sp /
         [xor ax,ax / call far StackCheck] ... user code ...
         ([mov sp,bp] pop bp | leave) / xor ax,ax / call far Halt.
         The `leave` tail is the {$G+} (286 codegen) spelling of
         `mov sp,bp; pop bp` (probes/py/gplusframe_probe.py).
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
    stack_check: bool = False   # prologue carried the xor/call StackCheck pair
    g_plus: bool = False        # epilogue is `leave`: {$G+} 286 codegen


def _is_far_reloc_call(i: Insn) -> bool:
    return i.far_call is not None and i.mnemonic == "lcall" and i.reloc


def split_main(insns: List[Insn], profile: Profile) -> Split:
    """Peel the synthetic prologue/epilogue off a swept main block."""
    n = len(insns)
    ok = n >= 4 and _is_far_reloc_call(insns[0])
    p = 1 if ok else 0
    # Between the System init call and the frame sits one far call
    # per uses-unit with an initialization section, in uses order
    # (probes/py/gplusframe_probe.py, cases GU1/GU2/GU3/GUP:
    # init-less units such as Dos get no call). Any run length is
    # glue, zero included: program statements only ever appear
    # after the frame, so pre-frame far calls cannot be user code.
    while ok and p < n and _is_far_reloc_call(insns[p]):
        p += 1
    ok = ok and p + 1 < n and insns[p].text == "push bp" and insns[p + 1].text == "mov bp, sp"
    p += 2 if ok else 0
    checked = False
    if ok and profile.stack_check and n >= p + 2 and insns[p].text == "xor ax, ax" and _is_far_reloc_call(insns[p + 1]):
        p += 2
        checked = True
    # Far/near calls after the frame and check pair are program
    # statements even when they immediately follow the glue (a
    # leading `Randomize;` is the stock example): they stay in
    # the body for the statement converters.
    e = n
    g_plus = False
    if ok and n - p >= 3 and _is_far_reloc_call(insns[-1]) \
            and insns[-2].text == "xor ax, ax":
        if insns[-3].text == "leave":
            # {$G+} spelling of `mov sp,bp; pop bp` (probe above:
            # every {$G+} main and procedure tail is `leave`).
            e = n - 3
            g_plus = True
        elif insns[-3].text == "pop bp":
            e = n - 3
            if e - 1 >= p and insns[e - 1].text == "mov sp, bp":
                e -= 1
        else:
            ok = False
    else:
        ok = False
    if not ok:
        return Split([], insns, [], False)
    return Split(insns[:p], insns[p:e], insns[e:], True,
                 stack_check=checked, g_plus=g_plus)


def _pascal_ident(name: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(os.path.basename(name))[0]) or "Prog"
    if stem[0].isdigit():
        stem = "P" + stem
    return stem[:1].upper() + stem[1:].lower()


def analyse(data: bytes, progress: Optional[Callable[[str], None]] = None
            ) -> Tuple[Artifact, Split, Optional[int], Dict[int, str], Set[int]]:
    if progress is None:
        art, split, system_seg, labels, pre = _analyse_cached(data)
        return art, split, system_seg, dict(labels), pre
    return _analyse_uncached(data, progress)


@lru_cache(maxsize=8)
def _analyse_cached(data: bytes
                    ) -> Tuple[Artifact, Split, Optional[int], Dict[int, str], Set[int]]:
    # Cached parse/split shared across repeat calls (145 per
    # bundle); labels copy out fresh since _asm_groups_once
    # extends them in place.
    return _analyse_uncached(data, None)


def _analyse_uncached(data: bytes,
                      progress: Optional[Callable[[str], None]] = None
            ) -> Tuple[Artifact, Split, Optional[int], Dict[int, str], Set[int]]:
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
    if progress is not None:
        # The main-segment disassembly is the long silent stretch;
        # it leads the analyse group (flush, before the work).
        progress("analyse: disassembling main code segment")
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


def _pas_string_parts(text: bytes) -> List[str]:
    """Juxtaposed literal elements spelling a short-string payload.

    Printable ASCII runs quote (an apostrophe doubles, as TPC
    requires); controls and high bytes use numeric character codes.
    TPC folds the juxtaposed elements to one constant (existing
    outputs rely on it), so element boundaries are safe wrap
    points for over-long spellings.
    """
    parts: List[str] = []
    literal = ""

    def flush() -> None:
        if literal:
            parts.append(f"'{literal}'")

    for byte in text:
        if 0x20 <= byte <= 0x7E:
            literal += chr(byte).replace("'", "''")
        else:
            flush()
            literal = ""
            parts.append(f"#{byte}")
    flush()
    return parts


def _pas_string_literal(text: bytes) -> str:
    """Pascal source spelling of a short-string payload.

    Printable ASCII is quoted (an apostrophe doubles, as TPC
    requires); controls and high bytes use numeric character codes.
    Keeping each printable run intact avoids changing the expression
    or accidentally treating a split quote as an apostrophe.
    """
    return "".join(_pas_string_parts(text)) or "''"


# Data-segment offsets of the standard Input/Output files.
# Statements naming them render implicitly (`WriteLn('x')`,
# `ReadLn(s)`): TPC binds those to its own always-open files. Each
# top-level run records the pair it measures (see _standard_pair
# and _undeclared_data); the default is the analyzed binary the
# explicit-form pairing was first measured on, and a render that
# cannot measure (a bare TPU) keeps it.
STANDARD_FILES: Set[int] = {0x06A2, 0x07A2}
_DEFAULT_STANDARD_FILES = (0x06A2, 0x07A2)


def set_standard_files(offsets: Sequence[int]) -> None:
    """Record the standard Input/Output offsets of one run."""
    STANDARD_FILES.clear()
    STANDARD_FILES.update(offsets)


def _standard_pair(pushed: Set[int], direct: Set[int],
                   data_refs: Set[int], texts: Set[int]) -> Set[int]:
    """Standard Input/Output offsets from the measured pair shape.

    The stock System's var symbols put Input at var-block offset
    0000h and Output at 0100h - one Text stride apart. Two Texts
    exactly one stride apart that application code only ever
    pushes as file operands, never Assigns directly and never
    addresses as data, are that pair: the linked System owns them
    and the application declares nothing there.
    """
    candidate = {off for off in pushed
                 if off in texts and off not in data_refs
                 and off not in direct}
    pair = {off for off in candidate
            if off + 256 in candidate}
    return pair | {off + 256 for off in pair}


_COMMENTS = True


def set_comments(enabled: bool) -> None:
    """Enable or disable emitted `{ ... }` notes process-wide.

    The config `[output] comments` key turns them off (default
    on); the notes never carry bytes or declarations (see
    code_ratio), so the compiled result is unchanged.
    """
    global _COMMENTS
    _COMMENTS = bool(enabled)


def comments_enabled() -> bool:
    """Whether `{ ... }` notes are emitted ([output] comments)."""
    return _COMMENTS


_SOURCE_CONTEXT: Tuple[str, str] = ("", "")


def set_source_context(name: str, version: str) -> None:
    """Source name/version for unit file headers (see reconstruct_bundle)."""
    global _SOURCE_CONTEXT
    _SOURCE_CONTEXT = (name, version)


def source_context() -> Tuple[str, str]:
    """(source basename, Turbo Pascal version) for the unit headers."""
    return _SOURCE_CONTEXT


# Small byte runs declare as independent scalar variables: the
# synthetic arrays were a modelling artifact (the analyzed images
# spell those cells as plain scalar variables), and per-cell
# scalars keep the identical layout while giving each cell its
# natural name. Larger runs are layout buffers and stay arrays.
_SCALAR_RUN_MAX = 32
_SCALAR_BYTES = True

# Scalar cells take their kinds from the evidence: cells referenced
# only by safe shapes (compares, plain moves) with signed-jump
# evidence declare ShortInt, the rest keep Byte; bytes stay exact
# either way (probe SCAST). `[output] conservative_bytes` restores
# the all-Byte reading.
_CONSERVATIVE_BYTES = False

# Drop filler fields that are exactly TPC alignment padding once
# the whole emitted project is asm-free (100% Pascal): the
# compiler regenerates the same pad before the aligned declaration.
# `[output] drop_padding = no` keeps the explicit filler fields.
_DROP_PADDING = True


def set_drop_padding(enabled: bool) -> None:
    """Drop exact alignment fillers from asm-free output
    ([output] drop_padding = no keeps them).

    A one-byte filler at an odd offset before an even-aligned
    declaration is the compiler's own padding, not a separate
    variable: with no asm left to pin raw bytes, TPC reinserts the
    pad. The gate is asm-free output; a byte-perfect link remains
    the caller's verification (see the bundle gate).
    """
    global _DROP_PADDING
    _DROP_PADDING = bool(enabled)


def set_conservative_bytes(enabled: bool) -> None:
    """Force every byte cell to the Byte kind ([output] conservative_bytes).

    The evidence kinds are the default (probe cellkind: the
    declaration kind is unobservable in compiled bytes, so cells
    take the kind that minimizes casts). This restores the
    all-Byte reading for comparison and tests.
    """
    global _CONSERVATIVE_BYTES
    _CONSERVATIVE_BYTES = bool(enabled)


def set_scalar_bytes(enabled: bool) -> None:
    """Declare small byte runs as per-cell scalars ([output]
    scalar_bytes = no turns this off).

    Both 8-bit readings are byte-identical (same layout, same
    access encodings), so this is a spelling choice: scalar cells
    by default, the synthetic array when the caller prefers the
    array flavour.
    """
    global _SCALAR_BYTES
    _SCALAR_BYTES = bool(enabled)


# Single-statement bodies drop their begin-end block (see
# _elide_begin_end): the block is structure, not bytes, and the
# bare body saves the pair and an indent level. `[output]
# elide_begin_end` picks `none` (keep the block), `next-line` or
# `same-line` (the default: join the statement onto the header
# while the line still fits). The module default mirrors the
# shipped config file.
_ELIDE_BEGIN_END = "same-line"
_ELIDE_MODES = ("none", "next-line", "same-line")


def set_elide_begin_end(mode: str) -> None:
    """Pick the single-statement body layout ([output] elide_begin_end).

    `none` keeps the begin-end block; `next-line` drops it and
    keeps the statement on its own line; `same-line` joins the
    statement onto its header while the result stays under the
    compiler's 127-column limit. All three compile
    byte-identically (probe COSTBEGIN bounds the bare structure).
    """
    global _ELIDE_BEGIN_END
    if mode not in _ELIDE_MODES:
        raise ValueError("elide_begin_end must be one of "
                         + ", ".join(_ELIDE_MODES))
    _ELIDE_BEGIN_END = mode



def _file_argument(name: str, offset: int) -> str:
    """Source text for a file operand, with trailing comma and space.

    The standard pair emits in the implicit form (`WriteLn('x')`,
    `ReadLn(s)`): TPC binds those to its own always-open Input and
    Output, while the explicit form would name a file nothing ever
    opens in the rebuild (the original openers are dead bytes in
    the rebuild). A probe proves the forms compile identically apart from
    the file word (probes/py/read_probe.py RD4). Any other known
    Text file keeps its explicit argument.
    """
    if offset in STANDARD_FILES:
        return ""
    return name + ", "


def _plain_spans(data: bytes, relocs: Set[int],
                 sites: Dict[int, Tuple[int, int, int]],
                 literals: Dict[int, bytes],
                 text_names: Dict[int, str],
                 assign_sites: Optional[Dict[int, Tuple[int, int, int, int]]] = None,
                 string_names: Optional[Dict[int, str]] = None,
                 mixed_sites: Optional[Dict[int, Tuple[int, int, int, int, int, int]]] = None,
                 int_names: Optional[Dict[int, str]] = None,
                 conds: Optional[Dict[int, Tuple[int, int, int, int, str]]] = None,
                 g_plus: bool = False
                 ) -> Tuple[Set[int], Set[int]]:
    """Which pre-entry spans can be emitted as plain procedures.

    Returns (plain, hoisted): `plain` holds span starts whose whole
    piece the compiler regenerates, `hoisted` the record offsets TPC
    would hoist for them (so those records are not also emitted as db
    data). A piece converts only when all of that holds:

    - every string record in the run before the span is the literal of
      a `WriteLn`, string-assignment, mixed-arity Write, or string
      compare call inside it. TPC drops an unused constant, so a record
      no statement names would vanish and shift every later relocation
      site;
    - the literals appear in the span in the same first-use order as
      the run. TPC emits literals in order of first use across
      statement kinds (probes WL1, MIXU), so a different order
      relocates the whole run;
    - each call's variable is a known Text (for WriteLn and the
      mixed Write), string (for assignment and compare conditions), or
      Integer (for the mixed Write's long arguments) variable, so it
      can be named rather than spelled numerically;
    - every compare's jump target stays inside its own span at an
      instruction start past the compare, and no other compare starts
      inside its body. Crossing or nesting conditions cannot share one
      procedure's byte ranges, so such spans stay assembler;
    - the span carries its own `55 8B E5` frame and `5D C3` epilogue
      (under `g_plus`, the `C9 C3` leave spelling of the same
      zero-local epilogue - probes/py/gplusregen_probe.py GPA).
      A plain `{$S-}` procedure regenerates exactly those five bytes
      (probe PFRAME), so dropping the originals lands them back.
      An `enter` head never qualifies: its locals are fused into
      the head TPC would have to size from declarations the plain
      path does not make.

    Overlapping call shapes resolve in address order, the same way the
    emitter consumes them, so the order checked here is the order
    emitted. A span that fails any test stays an `assembler;`
    procedure with its records as db data, exactly as before.
    """
    segments, _, _ = _pre_entry_segments(data, relocs)
    records = sorted(s for kind, s, _, _ in segments if kind == "string")
    if assign_sites is None:
        assign_sites = {}
    if string_names is None:
        string_names = {}
    if mixed_sites is None:
        mixed_sites = {}
    if int_names is None:
        int_names = {}
    if conds is None:
        conds = {}
    plain: Set[int] = set()
    hoisted: Set[int] = set()
    previous = 0
    for start, end in _procedure_spans(data):
        run = [s for s in records if previous <= s < start]
        previous = end
        inside = [addr for addr in sorted(sites) if start <= addr < end]
        inside += [addr for addr in sorted(assign_sites)
                   if start <= addr < end]
        inside += [addr for addr in sorted(mixed_sites)
                   if start <= addr < end]
        inside += [addr for addr in sorted(conds)
                   if start <= addr < end]
        # Instruction starts of this span, for the compare safety rules.
        span_starts = {i.addr for i in disassemble(data[start:end], start,
                                                  relocs)}
        if not run or not inside:
            continue
        tails = (bytes.fromhex("5dc3"), bytes.fromhex("c9c3")) \
            if g_plus else (bytes.fromhex("5dc3"),)
        if data[start:start + 3] != bytes.fromhex("5589e5") \
                or data[end - 2:end] not in tails:
            continue
        # Candidate statements in address order; a shape starting
        # inside an accepted shape's bytes is skipped, matching the
        # emitter's consumption below.
        order: List[int] = []
        usable = True
        accepted_end = start
        for addr in sorted(set(inside)):
            if addr in sites:
                length = sites[addr][2]
            elif addr in assign_sites:
                length = assign_sites[addr][3]
            elif addr in mixed_sites:
                length = mixed_sites[addr][5]
            else:
                length = conds[addr][3]
            if addr < accepted_end:
                continue
            accepted_end = addr + length
            if addr in sites:
                file_off, literal, _ = sites[addr]
                if literal not in literals or file_off not in text_names:
                    usable = False
                    break
                statement = (f"  WriteLn({_file_argument(text_names[file_off], file_off)}"
                             f"{_pas_string_literal(literals[literal])});")
            elif addr in assign_sites:
                var_off, literal, _, _ = assign_sites[addr]
                if literal not in literals or var_off not in string_names:
                    usable = False
                    break
                statement = (f"  {string_names[var_off]} := "
                             f"{_pas_string_literal(literals[literal])};")
            elif addr in mixed_sites:
                (file_off, long1_off, literal, long2_off, char_byte,
                 _) = mixed_sites[addr]
                if (literal not in literals or file_off not in text_names
                        or long1_off not in int_names
                        or long2_off not in int_names):
                    usable = False
                    break
                statement = (f"  Write({_file_argument(text_names[file_off], file_off)}"
                             f"{int_names[long1_off]}, "
                             f"{_pas_string_literal(literals[literal])}, "
                             f"{int_names[long2_off]}, "
                             f"{_pas_string_literal(bytes([char_byte]))});")
            else:
                var_off, literal, target, _, cond = conds[addr]
                if literal not in literals or var_off not in string_names:
                    usable = False
                    break
                statement = (f"  if {string_names[var_off]} {cond} "
                             f"{_pas_string_literal(literals[literal])} then")
                if target <= addr + length or target not in span_starts:
                    usable = False
                    break
                if any(other != addr and addr + length <= other < target
                       for other in conds if start <= other < end):
                    usable = False
                    break
            if len(statement) > 120:
                # A long source line is not folded across lines: doing
                # so would need a separately probe-verified shape.
                usable = False
                break
            if literal not in order:
                order.append(literal)
        if not usable or order != run:
            continue
        plain.add(start)
        hoisted.update(run)
    return plain, hoisted


def _writeln_sites(data: bytes, relocs: Set[int],
                    helpers: Dict[int, HelperShape]
                    ) -> Tuple[Dict[int, Tuple[int, int, int]],
                               Dict[int, bytes]]:
    """WriteLn call sites of a pre-entry, and the records they hoist.

    Returns (sites, literals): `sites` maps a site's first address to
    its (file offset, literal offset, byte length) per
    disasm.writeln_call; `literals` holds the record text of every
    literal offset that names an actual string record. A literal TPC
    would hoist but that no record backs has no text, so it cannot be
    rendered and the caller keeps the raw bytes.
    """
    segments, _, insns = _pre_entry_segments(data, relocs)
    text = {s: bytes(t) for kind, s, _, t in segments if kind == "string"}
    sites: Dict[int, Tuple[int, int, int]] = {}
    literals: Dict[int, bytes] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = writeln_call(group, n, helpers)
            if got is None:
                continue
            sites[group[n].addr] = got
            literals.setdefault(got[1], text.get(got[1], b""))
    return sites, {off: value for off, value in literals.items() if value}


def _strassign_sites(data: bytes, relocs: Set[int],
                     helpers: Dict[int, HelperShape]
                     ) -> Tuple[Dict[int, Tuple[int, int, int, int]],
                                Dict[int, bytes]]:
    """String-assignment sites of a pre-entry, and the records they hoist.

    Returns (sites, literals): `sites` maps a site's first address to
    its (variable offset, literal offset, maxlen, byte length) per
    disasm.str_const_assign; `literals` holds the record text of every
    literal offset that names an actual string record, exactly as for
    `_writeln_sites` so the two maps merge. Only 0xFF-maxlen sites
    record: anything else is a sized destination (capacity modeling
    is future work) or an Insert through a different core (probe
    MAXLEN) - either way not this statement, so its literal stays
    listed and its bytes stay BASM.
    """
    segments, _, insns = _pre_entry_segments(data, relocs)
    text = {s: bytes(t) for kind, s, _, t in segments if kind == "string"}
    sites: Dict[int, Tuple[int, int, int, int]] = {}
    literals: Dict[int, bytes] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = str_const_assign(group, n, helpers)
            if got is None or got[2] != 0xFF:
                continue
            sites[group[n].addr] = got
            literals.setdefault(got[1], text.get(got[1], b""))
    return sites, {off: value for off, value in literals.items() if value}


def _writemix_sites(data: bytes, relocs: Set[int],
                    helpers: Dict[int, HelperShape]
                    ) -> Tuple[Dict[int, Tuple[int, int, int, int, int, int]],
                               Dict[int, bytes]]:
    """Mixed-arity Write sites of a pre-entry, and the records they hoist.

    Returns (sites, literals): `sites` maps a site's first address to
    its (file offset, long1 offset, literal offset, long2 offset, char
    byte, byte length) per disasm.write_mixed_call; `literals` holds
    the record text of every literal offset that names an actual string
    record, exactly as for the other site maps so all three merge.
    """
    segments, _, insns = _pre_entry_segments(data, relocs)
    text = {s: bytes(t) for kind, s, _, t in segments if kind == "string"}
    sites: Dict[int, Tuple[int, int, int, int, int, int]] = {}
    literals: Dict[int, bytes] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = write_mixed_call(group, n, helpers)
            if got is None:
                continue
            sites[group[n].addr] = got
            literals.setdefault(got[2], text.get(got[2], b""))
    return sites, {off: value for off, value in literals.items() if value}


def _write_stmt_sites(data: bytes, relocs: Set[int],
                      helpers: Dict[int, HelperShape]
                      ) -> Tuple[Dict[int, Tuple[int, tuple, bool, int]],
                                 Dict[int, bytes]]:
    """Compositional Write/WriteLn sites of a pre-entry, and records they hoist.

    Returns (sites, literals): `sites` maps a site's first address to
    its (file offset, groups, is-writeln, byte length) per the shared
    disasm.write_stmt grammar (the same shapes the body commits
    through _body_write_sites); `literals` holds the record text of
    every string-group offset that names an actual string record,
    exactly as for the other site maps so all merge.
    """
    segments, _, insns = _pre_entry_segments(data, relocs)
    text = {s: bytes(t) for kind, s, _, t in segments if kind == "string"}
    sites: Dict[int, Tuple[int, tuple, bool, int]] = {}
    literals: Dict[int, bytes] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            if group[n].reloc:
                continue
            got = write_stmt(group, n, helpers)
            if got is None:
                continue
            file_off, groups, is_writeln, length = got
            if len(groups) == 1 and groups[0][0] == "str" and is_writeln:
                # The 1-arg WriteLn shape belongs to the narrow
                # path (writeln_call/chunk_writes); this family
                # is multi-group only, so the maps stay disjoint.
                # String-variable groups never take the narrow
                # path (cs literals only), so they stay here.
                if groups[0][1] == "cs":
                    continue
            sites[group[n].addr] = (file_off, groups, is_writeln, length)
            for part in groups:
                if part[0] == "str" and part[1] == "cs":
                    literals.setdefault(part[2], text.get(part[2], b""))
    return sites, {off: value for off, value in literals.items() if value}


def _cond_sites(data: bytes, relocs: Set[int],
                helpers: Dict[int, HelperShape]
                ) -> Tuple[Dict[int, Tuple[int, int, int, int, str]],
                           Dict[int, bytes]]:
    """String-compare condition sites of a pre-entry, and records they name.

    Returns (sites, literals): `sites` maps a site's first address to
    its (variable offset, literal offset, jump target, byte length,
    condition) per disasm.str_eq_cmp; `literals` holds the record text
    of every literal offset that names an actual string record, exactly
    as for the other site maps so all four merge.
    """
    segments, _, insns = _pre_entry_segments(data, relocs)
    text = {s: bytes(t) for kind, s, _, t in segments if kind == "string"}
    sites: Dict[int, Tuple[int, int, int, int, str]] = {}
    literals: Dict[int, bytes] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = str_eq_cmp(group, n, helpers)
            if got is None:
                continue
            sites[group[n].addr] = got
            literals.setdefault(got[1], text.get(got[1], b""))
    return sites, {off: value for off, value in literals.items() if value}


def _readln_sites(data: bytes, relocs: Set[int],
                  helpers: Dict[int, HelperShape]
                  ) -> Dict[int, Tuple[int, int, int, int]]:
    """ReadLn call sites of a pre-entry.

    Returns `sites` mapping a site's first address to its (file
    offset, string offset, maxlen, byte length) per
    disasm.readln_call. Unlike the WriteLn family no literal is
    involved, so there is nothing to hoist or merge.
    """
    _, _, insns = _pre_entry_segments(data, relocs)
    sites: Dict[int, Tuple[int, int, int, int]] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = readln_call(group, n, helpers)
            if got is None:
                continue
            sites[group[n].addr] = got
    return sites


def _readstr_sites(data: bytes, relocs: Set[int],
                   helpers: Dict[int, HelperShape]
                   ) -> Dict[int, Tuple[int, int, int, int]]:
    """Read (closer-form) call sites of a pre-entry.

    Returns `sites` mapping a site's first address to its (file
    offset, string offset, maxlen, byte length) per
    disasm.read_str_call. Like _readln_sites, nothing to hoist.
    """
    _, _, insns = _pre_entry_segments(data, relocs)
    sites: Dict[int, Tuple[int, int, int, int]] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = read_str_call(group, n, helpers)
            if got is None:
                continue
            sites[group[n].addr] = got
    return sites


def _bareread_sites(data: bytes, relocs: Set[int],
                    helpers: Dict[int, HelperShape]
                    ) -> Dict[int, Tuple[int, int]]:
    """Bare ReadLn(file) call sites of a pre-entry.

    Returns `sites` mapping a site's first address to its
    (file offset, byte length) per disasm.read_bare_call.
    """
    _, _, insns = _pre_entry_segments(data, relocs)
    sites: Dict[int, Tuple[int, int]] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = read_bare_call(group, n, helpers)
            if got is None:
                continue
            sites[group[n].addr] = got
    return sites


def _file_sites(data: bytes, relocs: Set[int],
                helpers: Dict[int, HelperShape]
                ) -> Tuple[Dict[int, Tuple[str, int, int, int]],
                           Dict[int, bytes]]:
    """Assign/Reset/Rewrite/Close sites of a pre-entry, and records they name.

    Returns (sites, literals): `sites` maps a site's first address
    to (kind, file offset, name offset or Rewrite flag, byte
    length) per disasm.assign_call and disasm.reset_rewrite_call
    (probes FILEIO in probes/py/fileio_probe.py); `literals`
    holds the record text of every Assign name that names an
    actual string record, exactly as for the WriteLn family so
    the maps merge. Close carries no name; Reset/Rewrite carry
    the entry meaning instead of an offset.
    """
    segments, _, insns = _pre_entry_segments(data, relocs)
    text = {s: bytes(t) for kind, s, _, t in segments if kind == "string"}
    sites: Dict[int, Tuple[str, int, int, int]] = {}
    literals: Dict[int, bytes] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = assign_call(group, n, helpers)
            if got is not None:
                file_off, name_off, length = got
                sites[group[n].addr] = ("assign", file_off, name_off,
                                        length)
                literals.setdefault(name_off, text.get(name_off, b""))
                continue
            got = reset_rewrite_call(group, n, helpers)
            if got is not None:
                file_off, is_rewrite, length = got
                sites[group[n].addr] = ("open", file_off, int(is_rewrite),
                                        length)
                continue
            got = close_call(group, n, helpers)
            if got is not None:
                file_off, length = got
                sites[group[n].addr] = ("close", file_off, 0, length)
    return sites, {off: value for off, value in literals.items() if value}


def _readint_sites(data: bytes, relocs: Set[int],
                   helpers: Dict[int, HelperShape]
                   ) -> Dict[int, Tuple[int, Tuple[str, int], bool, int]]:
    """Numeric Read/ReadLn call sites of a pre-entry.

    Returns `sites` mapping a site's first address to its (file
    offset, destination, terminator flag, byte length) per
    disasm.read_int_call. No literal is involved, so there is
    nothing to hoist or merge.
    """
    _, _, insns = _pre_entry_segments(data, relocs)
    sites: Dict[int, Tuple[int, Tuple[str, int], bool, int]] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = read_int_call(group, n, helpers)
            if got is None:
                continue
            sites[group[n].addr] = got
    return sites


def _longdiv_sites(data: bytes, relocs: Set[int],
                   helpers: Dict[int, HelperShape]
                   ) -> Dict[int, Tuple[int, int, int]]:
    """LongInt `L := L div M` sites of a pre-entry.

    Returns `sites` mapping a site's first address to its
    (destination offset, source offset, byte length) per
    disasm.long_div_assign.
    """
    _, _, insns = _pre_entry_segments(data, relocs)
    sites: Dict[int, Tuple[int, int, int]] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = long_div_assign(group, n, helpers)
            if got is None:
                continue
            sites[group[n].addr] = got
    return sites


def _random_sites(data: bytes, relocs: Set[int],
                  helpers: Dict[int, HelperShape]
                  ) -> Dict[int, Tuple[int, int, bool, int, Tuple, int]]:
    """Random-assignment sites of a pre-entry.

    Returns `sites` mapping a site's first address to its
    (destination, limit, limit-is-var, addend, callee, byte
    length) per disasm.random_call.
    """
    _, _, insns = _pre_entry_segments(data, relocs)
    sites: Dict[int, Tuple[int, int, bool, int, Tuple, int]] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = random_call(group, n, helpers)
            if got is None:
                continue
            sites[group[n].addr] = got
    return sites


def _lsubrand_sites(data: bytes, relocs: Set[int],
                    helpers: Dict[int, HelperShape]
                    ) -> Dict[int, Tuple]:
    """Long-sub-Random sites of a pre-entry.

    Returns `sites` mapping a site's first address to its
    disasm.long_sub_random_assign tuple (dst, m_op, m_mem,
    m_const, r_kind, r_val, r_shl, r_callee, byteoff,
    factor, byte length): `I := M +/- C + Random(L) -
    F * ShortInt(B)` with a widened M side, a constant or
    variable Random limit, and a shifted byte product,
    storing low-only.
    """
    _, _, insns = _pre_entry_segments(data, relocs)
    sites: Dict[int, Tuple] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = long_sub_random_assign(group, n, helpers)
            if got is None:
                continue
            sites[group[n].addr] = got
    return sites


def _lsubcall_sites(data: bytes, relocs: Set[int],
                    helpers: Dict[int, HelperShape]
                    ) -> Dict[int, Tuple]:
    """Long-sub-call sites of a pre-entry.

    Returns `sites` mapping a site's first address to its
    disasm.long_sub_call_assign tuple (dst offset, limit
    kind, limit value, callee, byte length): `L := L -
    F(N)` with a stashed call result, a LongInt pair load,
    `sub`/`sbb`, and a pair store.
    """
    _, _, insns = _pre_entry_segments(data, relocs)
    sites: Dict[int, Tuple] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = long_sub_call_assign(group, n, helpers)
            if got is None:
                continue
            sites[group[n].addr] = got
    return sites


def upcase_text(entry: Optional[Tuple[str, str]]) -> Optional[str]:
    """Statement for `X := UpCase(X)` over a named byte cell, else None.

    A string character is a Char already (probe UC1); a Byte or
    ShortInt cell goes through casts (probes UC2..UC5 in
    probes/py/upcase_probe.py). Shared with the unit renderer.
    """
    if entry is None or entry[1] not in ("byte", "shortint"):
        return None
    element = re.fullmatch(r"(?:Byte|ShortInt)\((.+\[\d+\])\)", entry[0])
    if element is not None:
        name = element.group(1)
        return f"  {name} := UpCase({name});"
    cast = "Byte" if entry[1] == "byte" else "ShortInt"
    return f"  {entry[0]} := {cast}(UpCase(Char({entry[0]})));"


def _expr_sites(data: bytes, relocs: Set[int]) -> Dict[int, Tuple]:
    """Word expression-store sites of a pre-entry: (dst, first, ops, len).

    The disasm.expr_store_assign shapes (probes EXPR/EXPR2 in
    probes/py/expr_probe.py and expr2_probe.py): constant-mul
    chains, multi-term add/sub chains, doubled terms and the
    single-op forms the shorter families do not take. The caller
    checks the operand kinds (same-kind only) and renders.
    """
    _, _, insns = _pre_entry_segments(data, relocs)
    sites: Dict[int, Tuple] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = expr_store_assign(group, n)
            if got is not None:
                sites[group[n].addr] = got
    return sites


def _trivial_pre_sites(data: bytes, relocs: Set[int],
                       unit_entries: Optional[Dict[int, Dict[int, str]]],
                       sigs: Optional[Dict[int, Dict[int, "Signature"]]],
                       word_names: Dict[int, Tuple[str, str]],
                       custom: bool = False,
                       ifaces: Optional[Dict[Tuple[int, int],
                                            Tuple]] = None
                       ) -> Dict[int, Tuple[str, str, int]]:
    """Trivial far-call sites of a pre-entry: (name, arg, length).

    Returns `sites` mapping a site's first address to its
    (procedure name, argument text, byte length) per
    disasm.trivial_call: bare far calls plus one pushed
    word/byte argument (`mov ax, N`, `mov al, c`, direct
    pushes) to a signature-backed unit entry. Shape first,
    name second - the name resolves from unit entries and
    the arity from extracted signatures, so a custom unit's
    same-shaped call stays out (the main block converts
    only signature-backed entries, like _body_items'
    attempt_trivial). Variable arguments render through
    word_names exactly as there (Word/Integer globals
    only); anything unnameable never records, so every
    site here renders and no literal hoisting applies.
    """
    if not unit_entries:
        return {}
    _, _, insns = _pre_entry_segments(data, relocs)
    sites: Dict[int, Tuple[str, str, int]] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            got = trivial_call(group, n, unit_entries, sigs or {},
                               custom=custom)
            if got is None:
                continue
            name, args, length = got
            if custom and ifaces is not None:
                # Signature-less entries: the bridge's calls must
                # confirm the arity against the callee's active
                # declaration (the unit's rule - see
                # unit_reconstruct.attempt_trivial: a caller may push
                # a word at a routine that takes none). Stock
                # signatures carry their own checks above; OMF-backed
                # units declare their externals bare, so their
                # zeroed bridge entries admit bare calls only.
                callee = None
                for k in range(n, len(group)):
                    if group[k].far_call is not None:
                        callee = group[k].far_call
                        break
                sig = (sigs or {}).get(callee[0], {}).get(callee[1]) \
                    if callee is not None else None
                if sig is None:
                    entry = ifaces.get(callee) if callee is not None \
                        else None
                    if entry is None:
                        continue
                    _, _, _, argwords, slots = entry
                    want_words = sum(2 if arg[0] == "longvar" else 1
                                     for arg in args)
                    if argwords != want_words:
                        continue
                    if args:
                        declared = [s for s in slots
                                    if not s.is_link and not s.is_result]
                        if len(declared) != len(args) or any(
                                s.is_var for s in declared):
                            continue
                        if args[0][0] == "longvar":
                            if declared[0].size != 4 \
                                    or declared[0].typename != "LongInt":
                                continue
                        elif declared[0].size > 2:
                            continue
            if n > 0 and group[n - 1].mnemonic == "push":
                # A preceding push belongs to this call (argument
                # setup is adjacent); the shape would strand it.
                continue
            arg_text = trivial_arg_text(args, word_names)
            if arg_text is None:
                continue
            sites[group[n].addr] = (name, arg_text, length)
    return sites


def _qualify_shape_sites(sites: Dict, targets: Set[int],
                         spans: list) -> Dict:
    """Drop any site a jump enters or that crosses a procedure span.

    Shared by every pre-entry statement family: pieces cut at
    span ends, and a converted shape's middle has no source
    position to label.
    """
    return {addr: site for addr, site in sites.items()
            if not any(addr < t < addr + site[-1] for t in targets)
            and any(s0 <= addr and addr + site[-1] <= s1
                   for s0, s1 in spans)}


def _qualify_file_sites(
        file_sites: Dict[int, Tuple[str, int, int, int]],
        text_names: Dict[int, str], literals: Dict[int, bytes],
        targets: Set[int], spans: list) -> Dict[int, Tuple[str, int, int, int]]:
    """File sites safe to convert, shared by emitter and gate.

    The file must name a Text variable, an Assign name a known
    record, no jump may land inside the shape, and the shape must
    sit within one procedure span (pieces cut at span ends).
    Qualified names join the caller's hoisted set so no db copy
    doubles the TPC-hoisted literal.
    """
    qualified: Dict[int, Tuple[str, int, int, int]] = {}
    for addr, (kind, file_off, arg, length) in file_sites.items():
        if file_off not in text_names:
            continue
        if kind == "assign" and arg not in literals:
            continue
        if any(addr < t < addr + length for t in targets):
            continue
        if not any(s0 <= addr and addr + length <= s1
                   for s0, s1 in spans):
            continue
        qualified[addr] = (kind, file_off, arg, length)
    return qualified


def _qualify_writeln_sites(
        writeln_sites: Dict[int, Tuple[int, int, int]],
        text_names: Dict[int, str], literals: Dict[int, bytes],
        targets: Set[int], spans: list) -> Dict[int, Tuple[int, int, int]]:
    """1-arg WriteLn sites safe to convert in any piece, shared by emitter and gate.

    The file must name a Text variable and the literal a known
    record, no jump may land inside the shape, the shape must sit
    within one procedure span (pieces cut at span ends), and the
    rendered line must fit TPC's 127-column limit (probe LL in
    probes/py/linelen_probe.py). Unlike plain pieces there is no
    whole-run rule: each site hoists only its own literal, and
    chunk literals are disjoint from every other family's
    (measured per input, pinned by the no-raw-namers test).
    """
    qualified: Dict[int, Tuple[int, int, int]] = {}
    for addr, (file_off, literal, length) in _qualify_shape_sites(
            writeln_sites, targets, spans).items():
        if file_off not in text_names:
            continue
        if literal not in literals:
            continue
        line = (f"  WriteLn({_file_argument(text_names[file_off], file_off)}"
                f"{_pas_string_literal(literals[literal])});")
        if len(line) > 127:
            continue
        qualified[addr] = (file_off, literal, length)
    return qualified


def _literal_namers(pre_insns) -> Dict[int, List[int]]:
    """`mov di, X` + `push cs` sites naming code-segment string records.

    The far-string-pointer setup shape (see _code_string_uses): only
    `push cs` loads count, data-segment setups push ds instead.
    Shared by the write and cond ownership helpers.
    """
    refs: Dict[int, List[int]] = {}
    for group in pre_insns.values():
        for pos, ins in enumerate(group):
            if ins.mnemonic == "mov" and ins.raw[:1] == b"\xbf" \
                    and len(ins.raw) == 3 \
                    and pos + 1 < len(group) \
                    and group[pos + 1].raw == b"\x0e":
                refs.setdefault(
                    int.from_bytes(ins.raw[1:3], "little"), []).append(
                        ins.addr)
    return refs


def _owned_chunk_literals(chunk_write_stmts: Dict[int, Tuple[str, int, tuple]],
                            pre_insns, hoisted: Set[int],
                            write_hoisted: Set[int]) -> Set[int]:
    """Chunk multi-write literals safe to hoist (drop their db).

    A literal drops only with every `mov di` + `push cs` namer
    inside a converted statement range; anything already
    hoisted stays out of the way. A staying record keeps a db
    copy beside the TPC-pooled one. Shared by the bundle build
    and the no-raw-namers test.
    """
    refs = _literal_namers(pre_insns)
    ranges = [(addr, addr + length)
              for addr, (_, length, _) in chunk_write_stmts.items()]
    owned: Set[int] = set()
    for _, (_, _, lits) in chunk_write_stmts.items():
        for lit in lits:
            if lit in hoisted or lit in write_hoisted or lit in owned:
                continue
            positions = refs.get(lit, [])
            if positions and all(
                    any(s <= p < e for s, e in ranges)
                    for p in positions):
                owned.add(lit)
    return owned


def _owned_cond_literals(chunk_conds: Dict[int, Tuple[str, int, int]],
                         cond_sites: Dict[int, Tuple[int, int, int, int, str]],
                         pre_insns, skip: Set[int]) -> Set[int]:
    """Chunk string-compare literals safe to hoist (drop their db).

    Every converted site names its literal in a Pascal
    statement, so TPC pools the record; a db copy would double
    it in place (an early render's chunk-cond conversions
    doubled such records right after a piece prologue, shifting
    every later byte). A literal drops only with every `mov di`
    + `push cs` namer inside a converted
    chunk-cond range, like the write helper; literals already
    hoisted by another family, or shared with a raw site, stay
    listed.
    """
    refs = _literal_namers(pre_insns)
    ranges = [(addr, addr + length)
              for addr, (_, length, _) in chunk_conds.items()]
    owned: Set[int] = set()
    for addr in chunk_conds:
        literal = cond_sites[addr][1]
        if literal in skip or literal in owned:
            continue
        positions = refs.get(literal, [])
        if positions and all(
                any(s <= p < e for s, e in ranges)
                for p in positions):
            owned.add(literal)
    return owned


def _or_rungs(pre_insns, addr: int, length: int) -> Set[int]:
    """Start addresses of an `or` chain's string compares (8 insns each)."""
    for insns in pre_insns.values():
        for n, insn in enumerate(insns):
            if insn.addr != addr:
                continue
            starts, total, k = set(), 0, n
            while k < len(insns) and total < length:
                if insns[k].raw[:1] == b"\xbf" and k + 3 < len(insns) \
                        and insns[k + 1].raw == b"\x1e":
                    starts.add(insns[k].addr)
                total += len(insns[k].raw)
                k += 1
            return starts
    return set()


def _qualify_chunk_cond_sites(
        cond_sites: Dict[int, Tuple[int, int, int, int, str]],
        string_names: Dict[int, str], literals: Dict[int, bytes],
        targets: Set[int], spans: list
        ) -> Dict[int, Tuple[str, int]]:
    """String-compare goto-ifs safe to convert in chunks.

    Item 4: pre-entry `if S = '<lit>' then goto L` over the
    shared str_eq_cmp shape (probe EQB in
    probes/py/eqpolar_probe.py pins the polarity; the GOTOP
    probe in probes/py/goto_probe.py plus two linked
    instances prove the goto lowering regenerates). A site
    converts when its variable names a string, its literal
    names a known record, no jump lands inside the shape, the
    shape sits within one procedure span, and the rendered
    line fits TPC's 127-column limit (probe LL). The jump
    condition inverts the if-then polarity (`jne` skips the
    body on mismatch, so the goto fires on `<>`). Plain
    pieces keep their structured-if path, so callers filter
    to chunk addresses (like chunk_writes); the target label
    stays referenced, so no else machinery is needed
    whatever follows. Literals hoist like chunk writes when every
    namer converted (see _owned_cond_literals): TPC pools the
    record the statement names, so a db copy would double it in
    place.
    Returns {addr: (statement, byte length, jump target)}.
    """
    qualified: Dict[int, Tuple[str, int, int]] = {}
    for addr, (var_off, literal, target, length, cond) in \
            cond_sites.items():
        if any(addr < t < addr + length for t in targets):
            continue
        if not any(s0 <= addr and addr + length <= s1
                   for s0, s1 in spans):
            continue
        if not any(s0 <= addr and target < s1 for s0, s1 in spans):
            # Procedure-local gotos only (see _pascal_label_name):
            # the splitter keeps label edges together, but a
            # cross-procedure edge has no legal spelling at all.
            continue
        if var_off not in string_names:
            continue
        if literal not in literals:
            continue
        line = (f"  if {string_names[var_off]} "
                f"{'<>' if cond == '=' else '='} "
                f"{_pas_string_literal(literals[literal])} then "
                f"goto {_pascal_label_name(target)};")
        if len(line) > 127:
            continue
        qualified[addr] = (line, length, target)
    return qualified


def _num_cond_sites(data: bytes, relocs: Set[int],
                      helpers: Dict[int, HelperShape]
                      ) -> Dict[int, tuple]:
    """Numeric compare-and-skip sites of a pre-entry.

    Returns {addr: num_cond hit} for the mem/reg short forms and
    the hi:lo long compares (see disasm.num_cond; the long rows
    render through the modeled LongInt pair, so units and main
    share the idiom); je-over far lowerings stay out
    (dispatch/far machinery owns them). Callers qualify and
    filter like the other site maps.
    """
    _, _, insns = _pre_entry_segments(data, relocs)
    sites: Dict[int, tuple] = {}
    for _, group in sorted(insns.items()):
        for n in range(len(group)):
            if group[n].reloc:
                continue
            # The hi:lo LongInt shapes are tried first: their first
            # `cmp hi ; jcc` pair also matches the short mem form,
            # which would otherwise return the slice as a plain
            # bodyless compare and strand the idiom (probe LN10
            # family; the units converted it all along).
            got = long_cond(group, n)
            if got is None or got[0] != "long":
                got = num_cond(group, n)
            if got is None or got[0] not in ("mem", "reg", "long"):
                continue
            sites[group[n].addr] = got
    return sites


def _cond_jump_targets(data: bytes, relocs: Set[int]) -> Dict[int, int]:
    """{jump-site address: branch target} for a pre-entry.

    The long goto twin needs the body's transfer: a long row's own
    target is the skip destination, while the twinned source
    (`if L rel C then goto J;`) jumps to J - the guard's transfer
    (probe LONGTWIN in probes/py/longtwin_probe.py banks every
    relation's cascade plus that transfer, the original's guard-chain
    idiom).
    """
    _, _, insns = _pre_entry_segments(data, relocs)
    sites: Dict[int, int] = {}
    for _, group in sorted(insns.items()):
        for ins in group:
            if ins.mnemonic == "jmp" and ins.branch_target is not None:
                sites[ins.addr] = ins.branch_target
    return sites


def _wordsub_text(site: Tuple, var_names: Dict[int, Tuple[str, str]]
                  ) -> Optional[str]:
    """Statement for one word_sub_byte_assign hit, else None.

    Shared by the main rows and the unit renderer (see
    _qualify_chunk_wordsub_sites for the probes).
    """
    word, byte, doubled, arg, imm_first, _ = site
    wentry = var_names.get(word)
    bentry = var_names.get(byte)
    if wentry is None or bentry is None \
            or bentry[1] not in ("byte", "shortint") \
            or wentry[1] not in ("word", "integer"):
        return None
    name = bentry[0]
    term = f"2 * {name}" if doubled else name
    rhs = (f"{wentry[0]} - {arg} - {term}" if imm_first
           else f"{wentry[0]} - {term} - {arg}")
    return f"  {wentry[0]} := {rhs};"


def _wordmul_text(site: Tuple, var_names: Dict[int, Tuple[str, str]]
                  ) -> Optional[str]:
    """Statement for one word_sub_mul_assign hit, else None (shared)."""
    word, term_a, term_b, mul_val, _ = site
    entries = [var_names.get(off) for off in (word, term_a, term_b)]
    if any(entry is None or entry[1] not in ("word", "integer")
           for entry in entries):
        return None
    wentry, aentry, bentry = entries
    return (f"  {wentry[0]} := {wentry[0]} - "
            f"({aentry[0]} - {bentry[0]}) * {mul_val};")


def _byteexpr_text(site: Tuple, var_names: Dict[int, Tuple[str, str]]
                   ) -> Optional[str]:
    """Statement for one byte_expr_word hit, else None (shared)."""
    dst, mul, word, op, arg, _ = site
    dentry = var_names.get(dst)
    entry = var_names.get(word)
    if dentry is None or dentry[1] not in ("byte", "shortint") \
            or entry is None or entry[1] != "integer":
        return None
    name = dentry[0]
    rhs = f"{name} + {entry[0]}"
    if mul is not None:
        rhs += f" * {mul}"
    rhs += f" {op} {arg}"
    return f"  {name} := {rhs};"


_JCC_REL = {"je": "=", "jne": "<>", "jl": "<", "jle": "<=",
            "jg": ">", "jge": ">=", "jb": "<", "jbe": "<=",
            "ja": ">", "jae": ">="}
_REL_FLIP = {"<": ">", "<=": ">=", ">": "<", ">=": "<=",
             "=": "=", "<>": "<>"}
_REL_NOT = {"<": ">=", "<=": ">", ">": "<=", ">=": "<",
            "=": "<>", "<>": "="}


def _arith_guard_text(got: Tuple, role: str,
                      var_names: Dict[int, Tuple[str, str]],
                      prefix: str) -> Optional[str]:
    """Condition text for one byte_arith_test guard, or None.

    The compiled compare is `(expr) rel [W]` with rel the jcc's taken
    meaning; the guard's conjunct is that meaning for a true-role jcc
    and its complement for a false-role jcc. The text always reads
    `[W] op expr` (the flipped relation), matching the artifact and
    probes OR4.
    """
    kind, byte_off, imm, word_off, jcc, _target, _length = got
    rel = _JCC_REL.get(jcc)
    bentry = var_names.get(byte_off)
    wentry = var_names.get(word_off)
    if rel is None or bentry is None or wentry is None:
        return None
    if bentry[1] not in ("byte", "shortint"):
        return None
    if wentry[1] not in ("word", "integer"):
        return None
    if role == "false":
        rel = _REL_NOT[rel]
    expr = (f"{prefix}{bentry[0]} + {imm}" if kind == "add"
            else f"{prefix}{bentry[0]} + {imm} + {prefix}{bentry[0]}")
    return f"{prefix}{wentry[0]} {_REL_FLIP[rel]} {expr}"


def or_ands_text(site: Tuple, var_names: Dict[int, Tuple[str, str]],
                 literals: Optional[Dict[int, bytes]] = None,
                 prefix: str = "") -> Optional[List[str]]:
    """Condition lines (`if ...`, `  or ...`, `... then`) for one
    or_ands_chain hit, else None when a guard has no name or a
    line runs past the listing width. Shared by the unit renderer.
    """
    disjuncts = site[0]
    parts: List[str] = []
    ok = True
    for run in disjuncts:
        terms: List[str] = []
        for kind, got, role, _length in run:
            if kind == "num":
                form, a, b, is_imm, width, jcc, target, glen = got
                if role == "true":
                    skip = _TAKEN_TO_SKIP.get(jcc)
                    if skip is None:
                        ok = False
                        break
                    text = if_cond_text(
                        (form, a, b, is_imm, width, skip,
                         target, glen), var_names, prefix)
                else:
                    text = if_cond_text(got, var_names, prefix)
            elif kind == "str":
                # The recorded jump is `je` (taken on equality,
                # "<>" in str_eq_cmp's skip reading) or `jne`;
                # the true edge is equality exactly when the
                # role and the jump agree.
                var_off, literal, _t, _l, skip_cond = got
                entry = var_names.get(var_off)
                text_lit = (literals or {}).get(literal)
                if entry is None or entry[1] != "string" \
                        or not text_lit:
                    ok = False
                    break
                equal_taken = skip_cond == "<>"
                rel = "=" if (role == "true") == equal_taken else "<>"
                text = (f"{prefix}{entry[0]} {rel} "
                        f"{_pas_string_literal(text_lit)}")
            else:
                text = _arith_guard_text(got, role, var_names, prefix)
            if text is None:
                ok = False
                break
            terms.append(f"({text})")
        if not ok:
            break
        parts.append(" and ".join(terms))
    if not ok or not parts:
        return None
    cond_lines: List[str] = []
    for n, part in enumerate(parts):
        head = "if " if n == 0 else "  or "
        last = n == len(parts) - 1
        line = head + part + (" then" if last else "")
        if len(line) > 118:
            return None
        cond_lines.append(line)
    return cond_lines


def _qualify_chunk_expr_sites(
        sites: Dict[int, Tuple],
        var_names: Dict[int, Tuple[str, str]],
        targets: Set[int], spans: list,
        plain: Set[int]
        ) -> Dict[int, Tuple[Tuple[str, ...], int, tuple]]:
    """Word expression stores safe to convert in chunks.

    Item 4 over the shared expr_store_assign shape (probes
    EXPR/EXPR2): `D := C * V + W`, `D := S + U + V - C`,
    `D := S * 2 + W - C`, `A * B` and `A * 2`, rendered back in
    the byte order TPC emitted. The destination and every
    variable operand must share one word/Integer kind (a mixed
    chain widens to 32 bits, probes ARTOP3/EXPR2), a leading
    constant stays raw (the recognizer admits it only onto
    `mul`, so it fits a Word destination; Integer destinations
    decline high values), and constant addends sign by the
    destination kind like the other arithmetic arms. Only chunk
    addresses land here; the shared label/span gates apply.
    """
    plain_ranges = [s for s in spans if s[0] in plain]
    qualified: Dict[int, Tuple[Tuple[str, ...], int, tuple]] = {}
    for addr, site in _qualify_shape_sites(
            sites, targets, spans).items():
        if any(s0 <= addr < s1 for s0, s1 in plain_ranges):
            continue
        statement = _expr_text(site, var_names)
        if statement is None or len(statement) > 120:
            continue
        qualified[addr] = ((statement,), site[-1], ())
    return qualified


def _expr_text(site: Tuple, var_names: Dict[int, Tuple[str, str]]
               ) -> Optional[str]:
    """Statement for one expr_store_assign hit, else None (shared)."""
    dst, start, ops, _ = site
    dentry = var_names.get(dst)
    if dentry is None or dentry[1] not in ("word", "integer"):
        return None
    kind = dentry[1]
    parts: List[str] = []
    if start[0] == "imm":
        value = start[1]
        if kind == "integer" and value >= 0x8000:
            return None
        parts.append(str(value))
    else:
        sentry = var_names.get(start[1])
        if sentry is None or sentry[1] != kind:
            return None
        parts.append(sentry[0])
    for op, arg in ops:
        if op in ("mul", "addv", "subv"):
            ventry = var_names.get(arg)
            if ventry is None or ventry[1] != kind:
                return None
            parts.append((" * " if op == "mul" else
                          " + " if op == "addv" else " - ")
                         + ventry[0])
        elif op == "shl2":
            parts.append(" * 2")
        elif op == "shl":
            parts.append(f" * {1 << arg}")
        else:
            value = arg
            if kind == "integer" and value >= 0x8000:
                value -= 0x10000
            parts.append((" + " if op == "add" else " - ")
                         + str(value))
    return f"  {dentry[0]} := " + "".join(parts) + ";"


def expr_stmt(insns: Sequence[Insn], pos: int,
              var_names: Dict[int, Tuple[str, str]]
              ) -> Optional[Tuple[str, int]]:
    """(statement, byte length) for a word/byte expression store.

    The main rows' expression families in their priority order
    (expr_store_assign, byte_expr_word, word_sub_mul_assign,
    word_sub_byte_assign; probes EXPR/EXPR2, AR1/AR6/AR7,
    WT1-WT3, SB1-SB8), for the unit renderer. None when no
    family matches or an operand is unnamed.
    """
    for shape, text in ((expr_store_assign, _expr_text),
                        (byte_expr_word, _byteexpr_text),
                        (word_sub_mul_assign, _wordmul_text),
                        (word_sub_byte_assign, _wordsub_text)):
        site = shape(insns, pos)
        if site is None:
            continue
        statement = text(site, var_names)
        return None if statement is None else (statement, site[-1])
    return None


def _qualify_chunk_num_conds(
        sites: Dict[int, tuple],
        var_names: Dict[int, Tuple[str, str]],
        targets: Set[int], spans: list,
        body_jumps: Optional[Dict[int, int]] = None
        ) -> Dict[int, Tuple[str, Optional[str], int, int, int]]:
    """Numeric compare ifs safe to convert in chunks.

    Item 4: pre-entry `if A rel B then begin ... end;` over
    the shared num_cond shape (`cmp, conditional jmp after,
    block, :after`), rendered through the shared
    if_cond_text (probes COND1/COND2 map every row; the
    polarity is already the body-executed one, so no
    inversion). A site converts when its operands render
    (word/integer kinds with matching jump signedness,
    immediates, ShortInt casts), no jump lands inside the
    shape, the shape sits within one procedure span, and each
    form fits TPC's 127-column limit (probe LL). Plain
    pieces keep their own (nonexistent - future work) path,
    so callers filter to chunk addresses; straight-line
    bodies are verified at emission (jump bodies take the
    goto twin).
    Returns {addr: (header, goto line, byte length, jump target,
    twin target)}: `header` is the structured `if ... then` text,
    `goto line` the taken-meaning `if ... then goto L;` twin for
    bodies the structured row cannot take (their jump content lies
    inside the cascade), both through the shared if_cond_text
    rules. Long rows carry relation names rather than mnemonics:
    their twin lands only when the body opens with a transfer
    (the guard-chain idiom - probe LONGTWIN in
    probes/py/longtwin_probe.py), naming that transfer's target;
    other long rows keep the structured header alone.
    """
    qualified: Dict[int, tuple] = {}
    for addr, got in sites.items():
        form, a, b, is_imm, width, jcc, target, length = got
        if any(addr < t < addr + length for t in targets):
            continue
        if not any(s0 <= addr and addr + length <= s1
                   for s0, s1 in spans):
            continue
        if not any(s0 <= addr and target < s1 for s0, s1 in spans):
            # Procedure-local bodies only: the emitter walks
            # the body to the target, which must stay in one
            # span (piece).
            continue
        text = if_cond_text(got, var_names, "")
        if text is None:
            continue
        line = f"  if {text} then"
        if len(line) > 127:
            continue
        goto_text = None
        twin_target = target
        if form == "long" and body_jumps is not None:
            transfer = body_jumps.get(addr + length)
            if transfer is not None:
                goto_text = (f"  if {text} then goto "
                             f"{_pascal_label_name(transfer)};")
                if len(goto_text) > 127:
                    goto_text = None
                else:
                    twin_target = transfer
        elif form != "long" and jcc != "je-over":
            # The taken meaning: the jump the site itself
            # writes (TAKEN-table spelling through the shared
            # skip renderer, no duplicated kind rules). Long
            # rows carry relation names, not mnemonics, and
            # their shape is consumed whole - no goto twin.
            taken = if_cond_text(
                (form, a, b, is_imm, width,
                 _TAKEN_TO_SKIP[jcc], target, length),
                var_names, "")
            if taken is not None:
                goto_text = (f"  if {taken} then goto "
                             f"{_pascal_label_name(target)};")
                if len(goto_text) > 127:
                    goto_text = None
        if goto_text is None and jcc != "je-over" and form != "long":
            # Neither form spells: no structured render (the
            # body may carry jumps) and no goto twin - keep
            # the site out of the map entirely so it cannot
            # strand its compare as a half-converted step.
            continue
        qualified[addr] = (line, goto_text, length, target,
                           twin_target)
    return qualified


def _qualify_chunk_assign_sites(
        sites: Dict[int, Tuple[int, int, int, int]],
        literals: Dict[int, bytes],
        string_names: Dict[int, str],
        targets: Set[int], spans: list
        ) -> Dict[int, Tuple[Tuple[str, ...], int, tuple]]:
    """String-assignment sites safe to convert in chunks.

    Item 4: the chunk analogue of the plain assign arm over
    the shared str_const_assign shape (probes ASGSTR/MIXU in
    probes/py/strassign_probe.py): the destination must name
    a string variable, the literal a known record at maxlen
    0xFF, no jump may land inside the shape, and the shape
    must sit within one procedure span. Plain pieces keep
    the plain path, so callers filter to chunk addresses
    (like chunk_writes); hoisting drops only fully-owned
    literals at the call site, never here.
    Returns {addr: ((statement,), byte length, (literal,))}.
    """
    qualified: Dict[int, Tuple[Tuple[str, ...], int, tuple]] = {}
    for addr, (var_off, lit_off, maxlen, length) in \
            _qualify_shape_sites(sites, targets, spans).items():
        if maxlen != 0xFF or var_off not in string_names:
            continue
        text = literals.get(lit_off)
        if text is None:
            continue
        statement = (f"  {string_names[var_off]} := "
                     f"{_pas_string_literal(text)};")
        if len(statement) > 120:
            continue
        qualified[addr] = ((statement,), length, (lit_off,))
    return qualified


def _qualify_plain_lsubrand_sites(
        sites: Dict[int, Tuple],
        var_names: Dict[int, Tuple[str, str]],
        targets: Set[int], spans: list,
        plain: Set[int]
        ) -> Dict[int, Tuple[Tuple[str, ...], int, tuple]]:
    """Long-sub-Random sites safe to convert in plain pieces.

    Item 4: the first plain numeric family (plain pieces had
    no numeric family yet) over the shared
    long_sub_random_assign shape (probe MONFREE in
    probes/py/monfree_probe.py): the destination and M side
    must name Integers, the byte a Byte cell rendered
    ShortInt, a variable Random limit an Integer, no jump
    may land inside the shape, the shape must sit within
    one procedure span, and the rendered line fits 120
    columns. Only plain-span addresses land here (chunk
    pieces keep the chunk families, like chunk_writes).
    Returns {addr: ((statement,), byte length, ())}.
    """
    plain_ranges = [s for s in spans if s[0] in plain]
    qualified: Dict[int, Tuple[Tuple[str, ...], int, tuple]] = {}
    for addr, site in _qualify_shape_sites(
            sites, targets, spans).items():
        if not any(s0 <= addr < s1 for s0, s1 in plain_ranges):
            continue
        (dst, m_op, m_mem, m_const, r_kind, r_val, r_shl,
         r_callee, byteoff, factor, length) = site
        if r_callee != ("helper", "random_limit"):
            # Signature-wide slot (probe SIGRAND in
            # probes/py/sigrand_probe.py); only the helper
            # callee renders - unit and near callees need
            # signature recovery.
            continue
        if r_kind not in ("imm", "mem"):
            # Pushed-variable limits combine only in the
            # call-assign family below (probe SIGCALL2);
            # this shape banks constant and doubled-variable
            # limits (probe MONFREE).
            continue
        if (r_kind == "imm" and r_shl != 0) or \
                (r_kind == "mem" and r_shl != 1):
            # Unprobed limit scalings (constant-doubled and
            # plain-variable limits combine only in other
            # families); the banked members use unscaled
            # constants and once-doubled variables.
            continue
        dentry = var_names.get(dst)
        mentry = var_names.get(m_mem)
        bentry = var_names.get(byteoff)
        rentry = var_names.get(r_val) if r_kind == "mem" \
            else ("", "integer")
        if dentry is None or dentry[1] != "integer":
            continue
        if mentry is None or mentry[1] != "integer":
            continue
        if bentry is None or bentry[1] not in ("byte", "shortint"):
            continue
        if r_kind == "mem" and (rentry is None
                                or rentry[1] != "integer"):
            continue
        const = m_const - 0x10000 if m_const >= 0x8000 \
            else m_const
        mtext = mentry[0] + (f" {m_op} {const}" if m_op else "")
        rtext = str(r_val) if r_kind == "imm" \
            else rentry[0] + (" * 2" if r_shl else "")
        btext = bentry[0] if bentry[1] == "shortint" \
            else f"ShortInt({bentry[0]})"
        statement = (f"  {dentry[0]} := {mtext} + "
                     f"Random({rtext}) - {factor} * "
                     f"{btext};")
        if len(statement) > 120:
            continue
        qualified[addr] = ((statement,), length, ())
    return qualified


def _qualify_chunk_write_stmts(
        sites: Dict[int, Tuple[int, tuple, bool, int]],
        text_names: Dict[int, str], literals: Dict[int, bytes],
        var_names: Dict[int, Tuple[str, str]],
        targets: Set[int], spans: list
        ) -> Dict[int, Tuple[str, int, tuple]]:
    """Multi-group Write/WriteLn sites safe to convert in chunks.

    Item 4: the chunk analogue of _body_write_sites over the
    shared write_stmt grammar (explicit widths and sub/mul/shl
    values, probes WWIDE/W5 in build/tmp/). A site converts
    when its file names a Text variable, every string group
    names a known record, every long names an Integer or
    LongInt (push-pair longs are LongInt, probe W1), every
    cbw names a byte-array cell rendered ShortInt (probe
    CBWCAST), every
    computed group renders through _computed_text, no jump
    lands inside the shape, the shape sits within one
    procedure span, and the rendered line fits TPC's
    127-column limit (probe LL). Plain pieces keep their own
    families, so callers filter to chunk addresses (like
    chunk_writes); hoisting drops only fully-owned literals
    at the call site, never here.
    Returns {addr: (statement, byte length, str literals)}.
    """
    qualified: Dict[int, Tuple[str, int, tuple]] = {}
    for addr, (file_off, groups, is_writeln, length) in \
            _qualify_shape_sites(sites, targets, spans).items():
        if file_off not in text_names:
            continue
        parts: List[str] = []
        lits: List[int] = []
        for part in groups:
            kind = part[0]
            if kind == "str":
                if part[1] == "ds":
                    # String variable (probe W678): no literal,
                    # no drop - see the body path.
                    entry = var_names.get(part[2])
                    if entry is None or entry[1] != "string":
                        parts = []
                        break
                    parts.append(entry[0])
                    continue
                if part[1] != "cs":
                    parts = []
                    break
                text = literals.get(part[2])
                if text is None:
                    parts = []
                    break
                parts.append(_pas_string_literal(text))
                lits.append(part[2])
            elif kind == "long":
                entry = var_names.get(part[1])
                if entry is None or entry[1] not in ("integer",
                                                     "longint"):
                    parts = []
                    break
                width = part[2] if len(part) > 2 else 0
                parts.append(entry[0] + (f":{width}" if width else ""))
            elif kind == "realtrunc":
                # Trunc(integer / real) written through the long
                # core (probe realwrite_probe.py). Chunk groups
                # are data-segment cells.
                source, operator, raw_real, width = \
                    part[1], part[2], part[3], part[4]
                if source[0] not in ("long", "int"):
                    parts = []
                    break
                entry = var_names.get(source[1])
                wanted = "longint" if source[0] == "long" else "integer"
                if entry is None or entry[1] != wanted:
                    parts = []
                    break
                from .unit_reconstruct import _real_literal
                parts.append(
                    f"Trunc({entry[0]} {operator} "
                    f"{_real_literal(raw_real)})"
                    + (f":{width}" if width else ""))
            elif kind == "wordlong":
                # Unsigned word widened (probe W9 in
                # probes/py/writebare_probe.py).
                entry = var_names.get(part[1])
                if entry is None or entry[1] != "word":
                    parts = []
                    break
                width = part[2] if len(part) > 2 else 0
                parts.append(entry[0] + (f":{width}" if width else ""))
            elif kind == "bytelong":
                # Unsigned byte widened (probe WB in
                # probes/py/writebare_probe.py). Chunk groups
                # are data-segment cells; frame sources stay
                # with the span rows.
                if part[1] != "global":
                    parts = []
                    break
                entry = var_names.get(part[2])
                if entry is None or entry[1] != "byte":
                    parts = []
                    break
                width = part[3] if len(part) > 3 else 0
                parts.append(entry[0] + (f":{width}" if width else ""))
            elif kind == "cbw":
                # Signed array byte (probe CBWCAST in
                # probes/py/cbwcast_probe.py): the cell names
                # `Bxxxx[i]` of kind "byte", rendered cast.
                entry = var_names.get(part[1])
                if entry is None \
                        or entry[1] not in ("byte", "shortint"):
                    parts = []
                    break
                width = part[2] if len(part) > 2 else 0
                source = entry[0] if entry[1] == "shortint" \
                    else f"ShortInt({entry[0]})"
                parts.append(source + (f":{width}" if width else ""))
            elif kind in ("sub", "mul", "shl", "add", "add4", "shl4", "inc2",
                            "div", "div1", "lmul", "dxsub", "dxshl",
                            "randsub"):
                rendered = _computed_text(part, var_names)
                if rendered is None:
                    parts = []
                    break
                parts.append(rendered[0])
            elif kind == "char":
                parts.append(_pas_string_literal(bytes([part[1]])))
            else:
                parts = []
                break
        if not parts and groups:
            continue
        from .unit_reconstruct import _fold_call
        name = "WriteLn" if is_writeln else "Write"
        if not groups:
            # A bare terminator: `WriteLn(Output)` and the
            # implicit `WriteLn;` compile identically (probe WB
            # in probes/py/writebare_probe.py).
            if file_off in STANDARD_FILES:
                line = f"  {name};"
            else:
                line = f"  {name}({text_names[file_off]});"
            if len(line) <= 120:
                qualified[addr] = ((line,), length, ())
            continue
        opener = f"  {name}({_file_argument(text_names[file_off], file_off)}"
        folded = _fold_call(opener, parts, ");", single_cap=116)
        # The listing wraps at 120 columns (see
        # _emit_db_lines), stricter than TPC's 127; the
        # 116 cap leaves room for reindent (which only ever
        # adds indentation). Over-long single items fail
        # the site.
        if any(len(line) > 120 for line in folded):
            continue
        qualified[addr] = (tuple(folded), length, tuple(lits))
    return qualified


def _computed_text(group, var_names
                   ) -> Optional[Tuple[str, int]]:
    """(Pascal text, metric anchor) for a computed long group.

    Item 4: sub/add/mul/shl shapes from the shared write_stmt
    grammar (probes WWIDE/WWIDE2 in build/tmp/). Memorands
    must name Integer variables - the `cdq` tail promotes
    signed (a Word takes `xor dx, dx`, probe W5) - while
    immediates render signed like Integer stores. Anything
    unnamed declines. The anchor meters the group as one
    plain long (see _write_extra_cost); the bundle gate
    trial-links every converted statement, which has the
    last word.
    """
    def operand(op):
        tag, val = op
        if tag == "imm":
            return (str(val - 0x10000 if val >= 0x8000 else val), None)
        entry = var_names.get(val)
        if entry is None:
            return None
        if entry[1] == "integer":
            return (entry[0], val)
        # Signed array bytes render through ShortInt (probe
        # CBWCAST in probes/py/cbwcast_probe.py banks the
        # widening; BYTEAR the arithmetic use). ShortInt cells
        # need no cast (probe SCAST).
        if entry[1] == "shortint":
            return (entry[0], val)
        if entry[1] == "byte":
            return (f"ShortInt({entry[0]})", val)
        return None

    def binary(left_op, right_op, operator):
        left = operand(left_op)
        right = operand(right_op)
        if left is None or right is None:
            return None
        (left_text, left_anchor), (right_text, right_anchor) = left, right
        anchor = left_anchor if left_anchor is not None else right_anchor
        return f"{left_text} {operator} {right_text}", anchor

    kind = group[0]
    width = group[-1]
    suffix = f":{width}" if width else ""
    if kind == "shl":
        entry = var_names.get(group[1])
        if entry is None or entry[1] != "integer":
            return None
        return f"{entry[0]} * 2{suffix}", group[1]
    if kind == "shl4":
        entry = var_names.get(group[1])
        if entry is None or entry[1] != "integer":
            return None
        return f"{entry[0]} * 4{suffix}", group[1]
    if kind == "inc2":
        entry = var_names.get(group[1])
        if entry is None or entry[1] != "integer":
            return None
        return f"{entry[0]} + 2{suffix}", group[1]
    if kind in ("sub", "mul"):
        pair = binary(group[1], group[2], "-")
        if pair is None:
            return None
        base, anchor = pair
        if kind == "mul":
            return f"({base}) * {group[3]}{suffix}", anchor
        return f"{base}{suffix}", anchor
    if kind == "div":
        pair = binary(group[1], group[2], "div")
        if pair is None:
            return None
        base, anchor = pair
        return f"{base}{suffix}", anchor
    if kind == "div1":
        pair = binary(group[1], group[2], "*")
        if pair is None:
            return None
        base, anchor = pair
        return f"({base}) div 1{suffix}", anchor
    if kind in ("dxsub", "dxshl"):
        got = [operand(op) for op in group[1:4]]
        if any(part is None for part in got):
            return None
        (btext, banchor), (immtext, _) = got[0], got[1]
        (mtext, manchor) = got[2]
        anchor = manchor if manchor is not None else banchor
        times = " * 2" if kind == "dxshl" else ""
        return f"{immtext} - {mtext} + {btext}{times}{suffix}", anchor
    if kind == "randsub":
        entry = var_names.get(group[1])
        if entry is None or entry[1] != "integer":
            return None
        imm = group[2] - 0x10000 if group[2] >= 0x8000 else group[2]
        return (f"{imm} * {entry[0]} - Random({entry[0]} * 2){suffix}",
                group[1])
    if kind == "lmul":
        intentry = var_names.get(group[1])
        longentry = var_names.get(group[2])
        if intentry is None or intentry[1] != "integer" \
                or longentry is None or longentry[1] != "longint":
            return None
        return f"{intentry[0]} * {longentry[0]}{suffix}", group[1]
    if kind in ("add", "add4"):
        pair = binary(group[1], group[2], "+")
        if pair is None:
            return None
        base, anchor = pair
        if kind == "add4":
            return f"({base}) * 4{suffix}", anchor
        return f"{base}{suffix}", anchor
    return None


def _body_write_sites(
        split: Split, helpers: Dict[int, HelperShape],
        var_names: Dict[int, Tuple[str, str]],
        literals: Dict[int, bytes]
) -> Tuple[Dict[int, Tuple[int, Tuple[Tuple[str, int], ...],
                                    bool, int, Tuple[int, ...],
                                    Tuple[str, ...]]],
           Set[int]]:
    """Convertible body Write/WriteLn sites and their droppable records.

    Item 4: the main block lowers Write/WriteLn exactly the way the
    pre-entry pieces do, through the shared compositional
    write_stmt grammar both units use (probes WL, W5, W678 in
    build/tmp/) - the narrow writeln_call/write_mixed_call
    shapes are strict subsets of it, so a single scan
    suffices here. A site converts when its file names a
    Text variable, every string group's literal names a known
    pre-entry record, every long group names an Integer (a Word
    operand widens with `xor dx, dx`, not `cdq` - probe W5),
    and every computed group renders through _computed_text
    (sub/mul/shl shapes, probe WWIDE; anything else stays an
    opaque long* pending its lowering). The taken range must span the shape's exact byte length
    with no label inside (a branch into the middle would lose its
    target) and the rendered line must fit TPC's 127-column limit
    (probe LL).

    Returns (sites, drops): `sites` maps a site's first address to
    (file offset, normalized groups, is-Writeln, byte length, taken
    addresses, rendered statement) with groups ("str", literal),
    ("long", offset) or ("char", byte); `drops` holds every literal
    offset whose `mov di` references all sit inside converted
    ranges. Those records drop from the pre-entry db listing
    (drop+hoist: TPC pools them at the part head, deduplicated per
    part - probe DUP - and the pooled bytes replace the dropped ones
    one-for-one, so every downstream offset holds). A literal any
    surviving instruction still names stays listed.
    """
    text_names = {off: name for off, (name, kind)
                  in var_names.items() if kind == "text"}
    body = split.body
    addrs = {ins.addr for ins in body}
    labels = {ins.branch_target for ins in body
              if ins.branch_target in addrs}

    def taken_from(n: int, length: int) -> Optional[Tuple[int, ...]]:
        """Addresses of the instructions spanning `length` bytes."""
        taken = [body[n].addr]
        cost = len(body[n].raw)
        m = n + 1
        while cost < length and m < len(body):
            taken.append(body[m].addr)
            cost += len(body[m].raw)
            m += 1
        if cost != length or any(a in labels for a in taken[1:]):
            return None
        return tuple(taken)

    sites: Dict[int, Tuple[int, Tuple[Tuple[str, int], ...],
                             bool, int, Tuple[int, ...], str]] = {}
    ranges: List[Tuple[int, int]] = []
    for n, first in enumerate(body):
        if first.reloc:
            continue
        # One shared scan: the narrow writeln_call and
        # write_mixed_call shapes match a strict subset of
        # write_stmt (verified on the corpus - every narrow
        # hit is a write_stmt hit with identical groups and
        # length), the same grammar units commit through.
        got = write_stmt(body, n, helpers)
        if got is None:
            continue
        file_off, raw_groups, is_writeln, length = got
        taken = taken_from(n, length)
        if taken is None or file_off not in text_names:
            continue
        parts: List[str] = []
        metric: List[Tuple[str, int]] = []
        for group in raw_groups:
            kind = group[0]
            if kind == "str":
                if group[1] == "ds":
                    # String variable (probe W678 in
                    # build/tmp/): no literal names it, so no
                    # record drops - the variable stays declared.
                    entry = var_names.get(group[2])
                    if entry is None or entry[1] != "string":
                        parts = []
                        break
                    parts.append(entry[0])
                    metric.append(("svar", group[2]))
                    continue
                text = literals.get(group[2])
                if text is None:
                    parts = []
                    break
                parts.append(_pas_string_literal(text))
                metric.append(("str", group[2]))
            elif kind == "long":
                entry = var_names.get(group[1])
                if entry is None or entry[1] not in ("integer",
                                                     "longint"):
                    parts = []
                    break
                width = group[2] if len(group) > 2 else 0
                parts.append(entry[0] + (f":{width}" if width else ""))
                metric.append(("long", group[1]))
            elif kind == "cbw":
                entry = var_names.get(group[1])
                if entry is None \
                        or entry[1] not in ("byte", "shortint"):
                    parts = []
                    break
                width = group[2] if len(group) > 2 else 0
                source = entry[0] if entry[1] == "shortint" \
                    else f"ShortInt({entry[0]})"
                parts.append(source + (f":{width}" if width else ""))
                metric.append(("long", group[1]))
            elif kind in ("sub", "mul", "shl", "add", "add4", "shl4", "inc2",
                            "div", "div1", "lmul", "dxsub", "dxshl",
                            "randsub"):
                rendered = _computed_text(group, var_names)
                if rendered is None:
                    parts = []
                    break
                text, anchor = rendered
                parts.append(text)
                metric.append(("long", anchor))
            elif kind == "char":
                parts.append(_pas_string_literal(bytes([group[1]])))
                metric.append(("char", group[1]))
            else:
                parts = []      # a computed long (probe W678)
                break
        if not parts:
            continue
        groups = tuple(metric)
        from .unit_reconstruct import _fold_call
        opener = (f"  {'WriteLn' if is_writeln else 'Write'}("
                  f"{_file_argument(text_names[file_off], file_off)}")
        folded = _fold_call(opener, parts, ");", single_cap=116)
        if any(len(line) > 120 for line in folded):
            continue
        sites[first.addr] = (file_off, groups, is_writeln,
                             length, taken, tuple(folded))
        ranges.append((n, n + len(taken)))
    # Drop+hoist: a record drops only while every `mov di` that names
    # it sits inside a converted range - a surviving reference would
    # dangle once the db copy is gone.
    ref_positions: Dict[int, List[int]] = {}
    for n, ins in enumerate(body):
        if ins.mnemonic == "mov" and ins.raw[:1] == b"\xbf" \
                and len(ins.raw) == 3:
            ref_positions.setdefault(
                int.from_bytes(ins.raw[1:3], "little"), []).append(n)
    drops: Set[int] = set()
    for _, groups, _, _, _, _ in sites.values():
        for kind, value in groups:
            if kind != "str":
                continue
            positions = ref_positions.get(value)
            if not positions:
                continue
            if all(any(s <= p < e for s, e in ranges)
                   for p in positions):
                drops.add(value)
    return sites, drops


def _pascal_string_runs(data: bytes, code_offsets: Optional[Set[int]] = None,
                        preferred_starts: Optional[Set[int]] = None,
                        anchored_starts: Optional[Set[int]] = None
                        ) -> List[Tuple[int, List[Tuple[int, bytes]]]]:
    """Find likely tables of adjacent Pascal short strings in an opaque data range.

    Results cache per input (pure function; see _procedure_spans).
    Admission is two-tiered over NUL-free chains (code
    offsets excluded). Tier 1 holds all-printable
    (0x20..0x7E) chains of two or more records at any
    size - VERY likely string tables, so the table size
    rule does not apply to them. Tier 2 holds the
    remaining NUL-free chains: the table rules (>= 2
    records and >= 20 bytes; longer lone strings; a
    short string at offset zero) are their backstop,
    while `anchored_starts` rescue sub-threshold shorts
    a `push cs` far-pointer use proves are literals, in
    a second phase joining only leftover space phase one
    leaves, so unanchored inputs behave exactly as
    before.
    """
    return _pascal_string_runs_cached(data, _frozen(code_offsets),
                                      _frozen(preferred_starts),
                                      _frozen(anchored_starts))


@lru_cache(maxsize=32)
def _pascal_string_runs_cached(
        data: bytes, code_offsets: Optional[FrozenSet[int]],
        preferred_starts: Optional[FrozenSet[int]],
        anchored_starts: Optional[FrozenSet[int]] = None
        ) -> List[Tuple[int, List[Tuple[int, bytes]]]]:
    """Find likely tables of adjacent Pascal short strings in an opaque data range.

    A string table needs at least two length-prefixed, non-NUL strings and 20
    bytes of total data - unless every payload byte is printable ASCII
    (tier 1: VERY likely a table at any size). Also retain longer isolated
    strings and a short string at offset zero. Candidates overlapping known
    code offsets (relocations, branch targets, instruction starts) are
    discarded.
    """
    if code_offsets is None:
        code_offsets = set()
    if preferred_starts is None:
        preferred_starts = set()
    size = len(data)
    # Blocked bytes as a prefix-sum array: each candidate record
    # tests one subtraction instead of scanning its whole range
    # against the offset set.
    blocked = bytearray(size + 1)
    for off in code_offsets:
        if 0 <= off < size:
            blocked[off] = 1
    pref = [0] * (size + 1)
    for pos in range(size):
        pref[pos + 1] = pref[pos] + blocked[pos]
    next_record = [-1] * size
    for start, length in enumerate(data):
        end = start + length + 1
        if not length or end > size:
            continue
        text = data[start + 1:end]
        if 0 not in text:
            # reject if any byte of the record (length + payload) hits a code offset
            if pref[end] - pref[start]:
                continue
            next_record[start] = end

    chain_count = [0] * size
    chain_end = [0] * size
    chain_printable = [False] * size
    preferred_count = [0] * size
    for start in range(size - 1, -1, -1):
        end = next_record[start]
        if end < 0:
            continue
        chain_count[start] = 1
        chain_end[start] = end
        preferred_count[start] = int(start in preferred_starts)
        printable = all(0x20 <= byte <= 0x7E
                        for byte in data[start + 1:end])
        if end < size and next_record[end] >= 0:
            chain_count[start] += chain_count[end]
            chain_end[start] = chain_end[end]
            preferred_count[start] += preferred_count[end]
            printable = printable and chain_printable[end]
        chain_printable[start] = printable

    candidates = []
    for start, count in enumerate(chain_count):
        if not count:
            continue
        end = chain_end[start]
        length = data[start]
        is_chain = count >= 2 and (end - start >= 20
                                   or chain_printable[start])
        is_standalone = count == 1 and (
            length >= 12 or (start == 0 and (length >= 4 or end == size)))
        if is_chain or is_standalone:
            candidates.append((start, end, count))

    # Prefer the strongest complete chains, and ignore candidate starts which
    # fall inside a selected Pascal string's payload.
    candidates.sort(key=lambda item: (-preferred_count[item[0]], -item[2],
                                      -(item[1] - item[0]), item[0]))
    selected = []
    for candidate in candidates:
        start, end, count = candidate
        if not any(start < other_end and other_start < end
                   for other_start, other_end, _ in selected):
            selected.append((start, end, count))
    if anchored_starts:
        # Tier 2: reference-backed shorts the table rules
        # miss. A sub-threshold chain or single starting at
        # a `push cs` far-pointer use joins whatever its
        # payload holds: chains are NUL-free by
        # construction, and high bytes are legitimate
        # literal content tier 1 cannot see. They join only
        # leftover space - an overlap with phase one keeps
        # the stronger chain, and anything the table already
        # admits is untouched - so the downstream tiling
        # and hoisting gates, not this rule, have the final
        # word on false positives.
        anchored = []
        for start in sorted(anchored_starts):
            if not 0 <= start < size:
                continue
            if data[start]:
                if not chain_count[start]:
                    continue
                count, end = chain_count[start], chain_end[start]
                length = data[start]
                if (count >= 2 and (end - start >= 20
                                    or chain_printable[start])) \
                        or (count == 1 and length >= 12) \
                        or (count == 1 and start == 0
                            and (length >= 4 or end == size)):
                    continue
                anchored.append((start, end, count))
                continue
            # A length-0 record (probe E2 in
            # probes/py/emptystr_probe.py: a `''` literal
            # operand pools `db 0`, referenced through the
            # same `mov di` plus `push cs` arm as any
            # literal): only a `push cs` anchored start
            # qualifies, never a bare byte - and only
            # leftover space, with the record's own byte
            # clearing the code-offset gate like every
            # phase-one record.
            end = start + 1
            if end > size or pref[end] - pref[start]:
                continue
            anchored.append((start, end, 1))
        anchored.sort(key=lambda item: (-preferred_count[item[0]],
                                        -item[2],
                                        -(item[1] - item[0]), item[0]))
        taken = [(start, end) for start, end, _ in selected]
        for start, end, count in anchored:
            if not any(start < other_end and other_start < end
                       for other_start, other_end in taken):
                selected.append((start, end, count))
                taken.append((start, end))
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


_PROLOGUE = b"\x55\x89\xe5"
# TPC's `interrupt` prologue prefix: all eight working
# registers, in this order, immediately before the ordinary
# `push bp; mov bp,sp` frame
# (probes/py/interruptframe_probe.py, both toolchains).
_INTERRUPT_HEAD = b"\x50\x53\x51\x52\x56\x57\x1E\x06" + _PROLOGUE
# TPC `assembler;` routines can carry pushf-balanced prologues
# with no `push bp` frame: raw near-called blocks, each ending
# `popf; ret`
# (probes/py/assemblerret_probe.py, both toolchains).
_RAW_HEAD = b"\x9c\x50\x53\x51\x52\x56\x57\x1E\x06"
# `enter imm16, 0`: the {$G+} {$S-} sized-frame head. TPC always
# emits nesting level 0, nested procedures included
# (probes/py/gplusframe_probe.py).
_ENTER = re.compile(rb"\xc8..\x00", re.S)


def _frozen(offsets: Optional[Set[int]]) -> Optional[FrozenSet[int]]:
    """Hashable cache key for an offset set (None stays None)."""
    return None if offsets is None else frozenset(offsets)


@lru_cache(maxsize=32)
def _procedure_spans(data: bytes, max_span: int = 0x10000) -> List[Tuple[int, int]]:
    """Locate procedure bodies: prologue -> matching epilogue.

    A span runs from a prologue to its epilogue, and the linear
    sweep in between must decode without a single undecodable
    byte. Head/tail spellings are TPC's per-directive frame
    shapes (probes/py/gplusframe_probe.py, both toolchains):
    `push bp; mov bp,sp` heads pair with `[mov sp,bp] pop bp`
    ({$G-}) or `leave` ({$G+} zero-local and {$S+} frames);
    `enter N,0` heads (the {$G+} {$S-} sized frame) pair with
    `leave` only - a {$G-} tail after an `enter` byte pattern
    is a coincidence inside other bytes, never a TPC frame.
    An `interrupt` handler closes with `pop ax; iret`
    (probes/py/interruptframe_probe.py, both toolchains), not
    with a stack-adjusting return.
    Everything inside a located span is code - including
    fragments the string record detector split out of the
    middle: strings sitting between a procedure's prologue and
    epilogue do not end the procedure, so mid-procedure gaps
    need no prologue of their own.

    Results cache per input (pure function; callers only read
    them - see disassemble's no-mutation contract for Insn).
    """
    heads: List[Tuple[int, int, Tuple[str, ...]]] = []
    i = data.find(_PROLOGUE)
    while i >= 0:
        heads.append((i, i + len(_PROLOGUE), ("pop bp", "leave")))
        i = data.find(_PROLOGUE, i + len(_PROLOGUE))
    j = data.find(_INTERRUPT_HEAD)
    while j >= 0:
        heads.append((j, j + len(_INTERRUPT_HEAD), ()))
        j = data.find(_INTERRUPT_HEAD, j + len(_INTERRUPT_HEAD))
    k = data.find(_RAW_HEAD)
    while k >= 0:
        heads.append((k, k + len(_RAW_HEAD), ("__raw__",)))
        k = data.find(_RAW_HEAD, k + len(_RAW_HEAD))
    for m in _ENTER.finditer(data):
        heads.append((m.start(), m.start() + 4, ("leave",)))
    spans: List[Tuple[int, int]] = []
    for i, start, tails in sorted(heads):
        end = sweep_until(
            data[start:min(len(data), i + max_span)], start,
            lambda prev, ins, tails=tails: (prev in tails
                and ins.mnemonic in ("ret", "retn", "retf"))
            or (ins.mnemonic == "iret" and prev == "pop ax")
            or (tails == ("__raw__",) and ins.mnemonic == "ret"
                and prev == "popf"))
        if end is not None:
            spans.append((i, end))
    return spans


@dataclass
class Frame:
    """Recovered frame of one procedure: parameters above bp, locals below it.

    Both lists hold (bp offset, access width) pairs in declaration order: the
    caller pushes parameters in source order, so the last declared one sits
    closest to bp at +4 and the first one highest; locals are allocated
    downward from bp in the same order, word slots at even offsets. `size` is
    the compiler's own local frame (the StackCheck immediate: 0 for an empty
    frame, None when the prologue carries no check - or, for an
    `enter N,0` head, the enter immediate itself: {$G+} {$S-} frames
    allocate their locals there and carry no check call) and
    `param_bytes` the callee-popped total read from `ret N`.

    Widths come from the accesses, not from a layout table: a buffer reached
    only through `lea` reports its address width instead of its extent, and a
    Byte parameter reads as 1 although value parameters occupy 2-byte slots -
    the offsets together with `param_bytes` give the exact slot boundaries.
    String and `var` parameters read as 4: TPC passes both as far pointers
    (`lds`/`les`, with the caller pushing segment and offset). Verified
    against TPC 7.0 output with known signatures (docs/analysis-log.md,
    2026-10-04).
    """
    params: List[Tuple[int, int]]
    locals: List[Tuple[int, int]]
    size: Optional[int]
    param_bytes: int


_BP_OPERAND = re.compile(r"\[bp([^\]]*)\]")
_BP_NUMBER = re.compile(r"([+-]?)\s*(0x[0-9a-f]+|\d+)")
# any register inside the brackets makes it an indexed form, not a plain slot
_BP_INDEX_REG = re.compile(r"\b(?:ax|bx|cx|dx|si|di|bp|sp"
                           r"|al|ah|bl|bh|cl|ch|dl|dh)\b")
# registers that carry an access width; bp/sp are the frame base, not a size
_BP_SIZE_REG = re.compile(r"\b(?:ax|bx|cx|dx|si|di"
                          r"|al|ah|bl|bh|cl|ch|dl|dh)\b")
_FAR_LOADS = ("lds", "les", "lss", "lfs", "lgs")


def _number(text: str) -> Optional[int]:
    """Capstone immediate as int (decimal, or 0x-prefixed hex); None if not a number."""
    try:
        return int(text, 16) if text[:2].lower() == "0x" else int(text, 10)
    except ValueError:
        return None


def _bp_offset(op_str: str) -> Optional[int]:
    """Displacement of a plain `[bp +/- n]` operand; None for indexed or bare forms."""
    m = _BP_OPERAND.search(op_str)
    if not m:
        return None
    inner = m.group(1)
    if _BP_INDEX_REG.search(inner):
        return None  # [bp + di + n] indexes a table, and bare [bp] is saved bp
    n = _BP_NUMBER.search(inner)
    if not n:
        return None
    value = int(n.group(2), 16) if n.group(2)[:2].lower() == "0x" else int(n.group(2))
    return -value if n.group(1) == "-" else value


def _slot_width(ins: Insn) -> int:
    """Access width of a bp operand: sized ptr wins, then far loads, then registers."""
    text = ins.text
    if "byte ptr" in text:
        return 1
    if "dword ptr" in text:
        return 4
    if ins.mnemonic in _FAR_LOADS:
        return 4  # a string parameter is passed as a far pointer
    if "word ptr" in text:
        return 2
    regs = _BP_SIZE_REG.findall(text)
    if any(r[1] in "lhb" for r in regs) and not any(r[1] in "xpsi" for r in regs):
        return 1
    return 2


def frame_of(insns: List[Insn]) -> Frame:
    """Recover a procedure's frame from its prologue, epilogue and bp operands."""
    params: Dict[int, int] = {}
    slots: Dict[int, int] = {}
    for ins in insns:
        off = _bp_offset(ins.op_str)
        if off is None or off == 0:
            continue
        width = _slot_width(ins)
        bank = params if off > 0 else slots
        bank[off] = max(bank.get(off, 0), width)
    size: Optional[int] = None
    if insns and insns[0].mnemonic == "enter" \
            and len(insns[0].raw) == 4 and insns[0].raw[3] == 0:
        # `enter N,0` (probe gplusframe GPSM): locals size is
        # the immediate; no StackCheck pair follows.
        size = int.from_bytes(insns[0].raw[1:3], "little")
    elif len(insns) >= 4 and insns[0].text == "push bp" \
            and insns[1].text == "mov bp, sp" \
            and insns[3].mnemonic == "lcall" and insns[3].far_call is not None:
        if insns[2].text == "xor ax, ax":
            size = 0
        elif insns[2].mnemonic == "mov" and insns[2].op_str.startswith("ax, "):
            size = _number(insns[2].op_str.split("ax, ", 1)[1])
    tail = next((i for i in reversed(insns)
                 if i.mnemonic in ("ret", "retf")), None)
    param_bytes = _number(tail.op_str) if tail else 0
    return Frame(
        params=[(o, params[o]) for o in sorted(params, reverse=True)],
        locals=[(o, slots[o]) for o in sorted(slots, reverse=True)],
        size=size,
        param_bytes=param_bytes or 0,
    )


@dataclass
class ParamSlot:
    """One recovered parameter: bp offset, slot size, Pascal kind.

    `is_var` marks `var` parameters (far pointers written through);
    `capacity` bounds `string[N]` value parameters (None is open
    `string`); `is_link` is retained for shape compatibility
    (recover no longer produces it: a link-shaped slot declares
    as Word) and `is_result` marks a hidden string-function
    result pointer - neither is declared, but both occupy stack
    the `ret N` count covers (link) or the frame teardown
    reclaims (result).
    """
    offset: int
    size: int
    is_var: bool
    typename: str
    capacity: Optional[int] = None
    is_link: bool = False
    is_result: bool = False


def _bp_operands(ins: Insn) -> List[Tuple[int, int]]:
    """(offset, access width) for each plain `[bp +/- n]` operand."""
    if "[bp" not in ins.op_str:
        return []
    return list(_bp_operands_cached(ins.mnemonic, ins.op_str))


@lru_cache(maxsize=8192)
def _bp_operands_cached(mnemonic: str, op_str: str
                        ) -> Tuple[Tuple[int, int], ...]:
    """(offset, access width) for each plain `[bp +/- n]` operand.

    The width comes from an explicit `byte/word/dword ptr`, else
    from the other operand's register (8-bit halves read 1,
    16-bit names read 2); indexed forms (`[bp + di]`) and bare
    `[bp]` never count. One instruction can yield two entries
    (`mov ax, word ptr [bp + 4]` reads 2 at +4 and... no -
    only the bracketed side counts; the register only sizes).
    """
    found: List[Tuple[int, int]] = []
    for piece in op_str.split(","):
        match = _BP_OPERAND.search(piece)
        if not match:
            continue
        inner = match.group(1)
        if _BP_INDEX_REG.search(inner):
            continue
        num = _BP_NUMBER.search(inner)
        if not num:
            continue
        value = int(num.group(2), 16) \
            if num.group(2)[:2].lower() == "0x" \
            else int(num.group(2))
        off = -value if num.group(1) == "-" else value
        width = 2
        if "byte ptr" in piece:
            width = 1
        elif "dword ptr" in piece:
            width = 4
        elif mnemonic in ("lds", "les", "lss", "lfs", "lgs"):
            width = 4               # far pointer load
        elif "word ptr" not in piece:
            regs = _BP_SIZE_REG.findall(op_str)
            if any(r[1] in "lhb" for r in regs) \
                    and not any(r[1] in "xpsi" for r in regs):
                width = 1
        found.append((off, width))
    return tuple(found)


def _loads_frame_ptr(insns: List[Insn], off: int) -> List[int]:
    """Positions loading `[bp+off]` into si/di (lds/les/mov)."""
    hits = []
    for pos, ins in enumerate(insns):
        if ins.mnemonic in ("lds", "les"):
            for target, width in _bp_operands(ins):
                if target == off and width == 4:
                    hits.append(pos)
        elif ins.mnemonic == "mov":
            for target, width in _bp_operands(ins):
                if target != off:
                    continue
                other = [p for p in ins.op_str.split(",")
                         if "[bp" not in p]
                if any(re.search(r"\b[sd]i\b", p) for p in other):
                    hits.append(pos)
    return hits


def _string_copy_at(insns: List[Insn], pos: int, end: int,
                     helpers: Optional[Dict[int, HelperShape]] = None
                     ) -> Optional[Tuple[str, Optional[int]]]:
    """A string-copy idiom opening at `pos`: direction and clamp.

    Returns ("in", cap) for a value-parameter copy (`lds si`
    from the slot, `rep movsb` to a local), ("out", None) for a
    hidden-result copy (`les di` of the slot, copy into it via
    `rep movsb`/`movsb` or a string-copy helper call), else
    None. `cap` bounds a clamped copy (`cmp al, N`); None is an
    unclamped full copy. Searches forward to `end`.
    """
    loader = insns[pos]
    if loader.mnemonic not in ("lds", "les"):
        return None
    direction = "in" if loader.mnemonic == "lds" else "out"
    cap: Optional[int] = None
    # A value-string entry copy is length-driven (`lodsb`
    # loads the length byte, `xchg cx, ax` makes it the
    # count): without the `lodsb` this is a constant-count
    # block copy from an untyped/pointer parameter, not a
    # string - a full-buffer copy (300h observed) is the
    # tell.
    saw_length = False
    for ins in insns[pos + 1:end]:
        if ins.mnemonic == "lodsb":
            saw_length = True
        if ins.mnemonic == "rep" or ins.text.startswith("rep "):
            if direction == "in" and not saw_length:
                return None
            return direction, cap
        if ins.mnemonic == "movsb" or ins.mnemonic == "movsw":
            if direction == "in" and not saw_length:
                return None
            return direction, cap
        if direction == "out" and helpers is not None \
                and ins.mnemonic == "lcall" and ins.far_call is not None:
            found = helpers.get(ins.far_call[1])
            if found is not None and (found.name.startswith("str_")
                                       or found.name in ("str_assign",
                                                         "str_copy")):
                return direction, cap
        match = re.match(r"^cmp al, (0x[0-9a-f]+|\d+)$", ins.text)
        if match and direction == "in":
            text = match.group(1)
            cap = int(text, 16) if text[:2] == "0x" else int(text)
    return None


def _far_slot_helper(body: List[Insn], load_pos: int,
                     helpers: Dict[int, HelperShape]) -> Optional[str]:
    """Helper fingerprint consuming a pushed far pointer, else None.

    Follows `les/lds`-loaded seg:off through its pushes to the
    next far call: the slot must be pushed (seg then off, in
    either order with the loader's registers) before that call,
    else the helper belongs to another argument (e.g. a later
    WriteLn(s) after a `var` store-through). String helpers
    (str_eq, text_write_*, str_insert, str_assign cores) name
    strings, text-file helpers (assign/reset/rewrite/close/io)
    name Text files; untyped/typed-file cores decline (their
    128-byte records are not Text).
    """
    loader = body[load_pos]
    regs = set()
    for piece in loader.op_str.split(","):
        piece = piece.strip()
        if re.fullmatch(r"(es|ds)", piece):
            regs.add(piece)
        elif re.fullmatch(r"(si|di|bx)", piece):
            regs.add(piece)
    pushed_seg = pushed_off = False
    for ins in body[load_pos + 1:]:
        if re.search(r"\bes:\[", ins.text):
            return None           # store-through var, not a helper arg
        if ins.mnemonic == "push":
            text = ins.text
            if re.fullmatch(r"push (es|ds|ss|cs)", text):
                pushed_seg = True
            elif re.fullmatch(r"push (si|di|bx)", text):
                pushed_off = True
            elif "di" in text or "si" in text:
                pushed_off = True
        if ins.mnemonic == "lcall" and ins.far_call is not None:
            if not (pushed_seg and pushed_off):
                return None
            found = helpers.get(ins.far_call[1])
            if found is None:
                return None
            name = found.name
            if name.startswith(("str_", "text_")) or name in (
                    "str_assign", "str_copy", "str_insert",
                    "str_delete", "str_concat", "str_pos"):
                return "string"
            if name in UNTYPED_FILE_HELPERS:
                # Untyped/typed-file cores take 128-byte records,
                # not Text: the slot stays opaque until `var f:
                # file` parameters are modeled (a `Text` guess
                # would mistype the signature).
                return None
            if "file" in name or name in (
                    "file_assign", "file_close", "file_reset",
                    "file_rewrite", "io_check"):
                return "Text"
            return None
        if ins.mnemonic in ("ret", "retf", "lret", "iret") \
                or (ins.branch_target is not None
                    and ins.mnemonic not in ("call", "lcall")):
            return None
    return None


def _classify_far_slot(body: List[Insn], off: int,
                       variables: Dict[int, Tuple[str, str]],
                       helpers: Dict[int, HelperShape],
                       reasons: List[str]) -> Optional[ParamSlot]:
    """One 4-byte slot: value string, var, or file."""
    loads = _loads_frame_ptr(body, off)
    # A value-string copy reads the slot with `lds` and `rep
    # movsb`s it into a local.
    for pos in loads:
        if body[pos].mnemonic != "lds":
            continue
        hit = _string_copy_at(body, pos, len(body))
        if hit is not None and hit[0] == "in":
            cap = hit[1]
            reasons.append(f"string@{off}"
                           + (f"[{cap}]" if cap is not None else ""))
            return ParamSlot(off, 4, False, "string", cap,
                             False, False)
    # Written through (`les` + `es:` stores) or passed to a
    # helper: a `var` of the accessed width (string/file by
    # helper fingerprint; a dword store pair `es:[di]` plus
    # `es:[di+2]` is a LongInt).
    for pos in loads:
        if body[pos].mnemonic != "les":
            continue
        helper_kind = _far_slot_helper(body, pos, helpers)
        if helper_kind == "string":
            reasons.append(f"var-string@{off}")
            return ParamSlot(off, 4, True, "string", None,
                             False, False)
        if helper_kind == "Text":
            reasons.append(f"var-text@{off}")
            return ParamSlot(off, 4, True, "Text", None,
                             False, False)
    for pos in loads:
        if body[pos].mnemonic != "les":
            continue
        window = body[pos + 1:pos + 14]
        # Stop at the next `les`: its stores belong to another
        # pointer slot (back-to-back pointers would otherwise
        # share one window and misread a byte var as a word).
        for at, nxt in enumerate(window):
            if nxt.mnemonic == "les":
                window = window[:at]
                break
        stores = [n for n in window if re.search(r"\bes:\[", n.text)]
        if not stores:
            continue
        if any(re.search(r"\bes:\[di \+ 2\]", n.text) for n in stores):
            reasons.append(f"var-longint@{off}")
            return ParamSlot(off, 4, True, "LongInt", None,
                             False, False)
        byte_store = re.compile(
            r"es:\[[^\]]+\],\s*(al|ah|bl|bh|cl|ch|dl|dh)\b")
        if all("byte ptr" in n.text or byte_store.search(n.text)
               for n in stores):
            reasons.append(f"var-byte@{off}")
            return ParamSlot(off, 4, True, "Byte", None,
                             False, False)
        reasons.append(f"var-word@{off}")
        return ParamSlot(off, 4, True, "Word", None,
                         False, False)
    # Read-only through `les` with no helper: a var of the
    # accessed width (const-eligible, but `var` is byte-safe).
    if loads and any(body[p].mnemonic == "les" for p in loads):
        reasons.append(f"var-word@{off}")
        return ParamSlot(off, 4, True, "Word", None, False, False)
    # Passed on to a string helper through `lds` (no entry
    # copy): a const-eligible string, spelled `var` like the
    # read-only `les` arm above.
    for pos in loads:
        if body[pos].mnemonic != "lds":
            continue
        if _far_slot_helper(body, pos, helpers) == "string":
            reasons.append(f"var-string@{off}")
            return ParamSlot(off, 4, True, "string", None,
                             False, False)
    # Any other read-only far slot (a constant-count block
    # copy, plain deref reads): the pointer itself is the
    # value - no entry copy, no store-through. Spelled
    # Pointer; a converted caller whose pushes disagree
    # declines at the call row instead of miscompiling.
    if loads:
        reasons.append(f"pointer@{off}")
        return ParamSlot(off, 4, False, "Pointer", None,
                         False, False)
    return None


def _classify_long_pair(body: List[Insn], off: int,
                        variables: Dict[int, Tuple[str, str]]
                        ) -> Optional[ParamSlot]:
    """Two adjacent word halves: LongInt with long context."""
    # A signed 32-bit compare names the halves together: the
    # high word in DX against [off+2], the low word in AX
    # against [off]. Two unrelated Word parameters do not pair
    # their registers this way.
    compared: Dict[int, str] = {}
    for ins in body:
        if ins.mnemonic != "cmp":
            continue
        match = re.search(
            r"cmp\s+(ax|dx),\s*(?:word ptr\s*)?\[bp \+ (\d+)\]",
            ins.text)
        if match is not None:
            compared[int(match.group(2))] = match.group(1)
    if compared.get(off) == "ax" and compared.get(off + 2) == "dx":
        return ParamSlot(off, 4, False, "LongInt", None,
                         False, False)
    for pos, ins in enumerate(body):
        if ins.mnemonic in ("adc", "sbb"):
            ops = ins.op_str.replace(" ", "")
            if f"[bp+{off}]" in ops or f"[bp+{off + 2}]" in ops:
                return ParamSlot(off, 4, False, "LongInt", None,
                                 False, False)
        if ins.mnemonic == "push" and pos + 1 < len(body):
            nxt = body[pos + 1]
            if nxt.mnemonic == "push" \
                    and f"[bp + {off}]" in ins.text \
                    and f"[bp + {off + 2}]" in nxt.text:
                return ParamSlot(off, 4, False, "LongInt", None,
                                 False, False)
    # Halves loaded as a pair (`mov R1, [off]; mov R2,
    # [off+2]`) and stored to consecutive words travel as one
    # 32-bit value - either to a longint-typed global or to an
    # adjacent address pair (a LongInt global's two words, or
    # any consecutive pair the decoder has not typed).
    loads: Dict[str, int] = {}
    for ins in body:
        if ins.mnemonic != "mov":
            continue
        sides = ins.op_str.split(",")
        if len(sides) != 2:
            continue
        dst, src = sides[0].strip(), sides[1].strip()
        for half in (off, off + 2):
            if f"[bp + {half}]" in src and re.fullmatch(
                    r"(ax|bx|cx|dx|si|di)", dst):
                loads[dst] = half
    if not any({loads[a], loads[b]} == {off, off + 2}
               for a in loads for b in loads if a != b):
        return None
    stores: Dict[int, str] = {}
    for ins in body:
        if ins.mnemonic != "mov":
            continue
        sides = ins.op_str.split(",")
        if len(sides) != 2:
            continue
        dst, src = sides[0].strip(), sides[1].strip()
        match = re.search(r"\[(0x[0-9a-f]+)\]", dst)
        if not match or src not in loads:
            continue
        addr = int(match.group(1), 16)
        stores[addr] = src
        if variables.get(addr, ("", ""))[1] == "longint":
            return ParamSlot(off, 4, False, "LongInt", None,
                             False, False)
    addrs = sorted(stores)
    if any(b - a == 2 and stores[a] in loads and stores[b] in loads
           and loads[stores[a]] != loads[stores[b]]
           for a, b in zip(addrs, addrs[1:])):
        return ParamSlot(off, 4, False, "LongInt", None,
                         False, False)
    return None


def _classify_real_slot(body: List[Insn], off: int,
                        variables: Dict[int, Tuple[str, str]],
                        helpers: Dict[int, HelperShape]
                        ) -> Optional[ParamSlot]:
    """A 6-byte slot: Real with real context, else None."""
    blob = " ".join(ins.text for ins in body)
    if re.search(r"\b(fld|fstp|fadd|fsub|fmul|fdiv|fcomp)\b", blob):
        return ParamSlot(off, 6, False, "Real", None, False, False)
    for ins in body:
        if ins.mnemonic == "lcall" and ins.far_call is not None:
            found = helpers.get(ins.far_call[1])
            # Only a helper that moves a Real *slot* proves the
            # six bytes; operator helpers (real_mul, int_to_real,
            # real_trunc) work on registers and say nothing about
            # an arbitrary stack triple they happen to sit near.
            if found is not None and found.name in ("real_load",
                                                    "real_store"):
                return ParamSlot(off, 6, False, "Real", None,
                                 False, False)
    # Three halves loaded to regs and stored to three
    # consecutive words travel as one 48-bit Real (TPC has no
    # typed Real globals in `_var_name_map`, so the address
    # triple itself is the evidence).
    loads: Dict[str, int] = {}
    for ins in body:
        if ins.mnemonic != "mov":
            continue
        sides = ins.op_str.split(",")
        if len(sides) != 2:
            continue
        dst, src = sides[0].strip(), sides[1].strip()
        for half in (off, off + 2, off + 4):
            if f"[bp + {half}]" in src and re.fullmatch(
                    r"(ax|bx|cx|dx|si|di)", dst):
                loads[dst] = half
    if len({loads[r] for r in loads}) == 3:
        stores: Dict[int, str] = {}
        for ins in body:
            if ins.mnemonic != "mov":
                continue
            sides = ins.op_str.split(",")
            if len(sides) != 2:
                continue
            dst, src = sides[0].strip(), sides[1].strip()
            match = re.search(r"\[(0x[0-9a-f]+)\]", dst)
            if match and src in loads:
                stores[int(match.group(1), 16)] = src
        addrs = sorted(stores)
        triples = [addrs[k:k + 3] for k in range(len(addrs) - 2)]
        if any(b - a == 2 and c - b == 2
               and len({loads[stores[a]], loads[stores[b]],
                        loads[stores[c]]}) == 3
               for a, b, c in triples):
            return ParamSlot(off, 6, False, "Real", None,
                             False, False)
    return None


def _classify_scalar_slot(body: List[Insn], off: int,
                          touched: Dict[int, Tuple[int, List[int]]]
                          ) -> Optional[Tuple[bool, str]]:
    """(is_var, typename) for one 2-byte scalar slot."""
    width, positions = touched[off]
    refs = [body[p].text for p in positions]
    joined = " ".join(refs)
    if width == 1 or off % 2:
        # A byte in a word slot: Boolean for a `cmp/test ..., 0/1`
        # feeding a conditional jump, Char for a compare against
        # a printable ASCII code feeding a jump, else Byte.
        # (TPC spells character literals as hex immediates, so
        # quoted characters never appear in disassembly.)
        # Boolean needs every compared immediate at 0/1: a slot
        # tested against 2..N is a Byte case chain (a value
        # laddered through 1, 2, 3, 4), never a
        # Boolean - one `cmp ..., 1` among them must not claim it.
        seen: Set[int] = set()
        for p in positions:
            probe = body[p]
            if probe.mnemonic not in ("cmp", "test"):
                continue
            probe_match = re.search(r", (0x[0-9a-f]+|\d+)$",
                                    probe.text)
            if probe_match is None:
                continue
            probe_text = probe_match.group(1)
            seen.add(int(probe_text, 16)
                     if probe_text[:2] == "0x"
                     else int(probe_text))
        boolean_ok = bool(seen) and all(v in (0, 1) for v in seen)
        for p in positions:
            ins = body[p]
            if ins.mnemonic not in ("cmp", "test"):
                continue
            match = re.search(r", (0x[0-9a-f]+|\d+)$", ins.text)
            if not match:
                continue
            text = match.group(1)
            value = int(text, 16) if text[:2] == "0x" else int(text)
            nxt = body[p + 1] if p + 1 < len(body) else None
            jumps = nxt is not None and nxt.mnemonic in (
                "je", "jne", "jl", "jle", "jg", "jge", "ja",
                "jae", "jb", "jbe")
            if boolean_ok and value in (0, 1) \
                    and (jumps or ins.mnemonic == "test"):
                return False, "Boolean"
            if 0x20 <= value <= 0x7E and jumps:
                return False, "Char"
        if re.search(r"'[^']'", joined):
            return False, "Char"
        return False, "Byte"
    # A full word: Integer with signed evidence (a `cwd`/`cdq`
    # promotion of the loaded value, or a cmp feeding a signed
    # jump), else Word.
    for p in positions:
        ins = body[p]
        if ins.raw == b"\x99":
            prev = body[p - 1] if p > 0 else None
            if prev is not None and f"[bp + {off}]" in prev.text:
                return False, "Integer"
        if ins.mnemonic == "mov" and f"[bp + {off}]" in ins.text:
            for nxt in body[p + 1:p + 4]:
                if nxt.raw == b"\x99":
                    return False, "Integer"
                if nxt.mnemonic in ("mov", "push", "cmp", "add", "sub",
                                    "les", "lds", "call", "lcall"):
                    break
        if ins.mnemonic == "cmp":
            nxt = body[p + 1] if p + 1 < len(body) else None
            if nxt is not None and nxt.mnemonic in (
                    "jl", "jle", "jg", "jge"):
                return False, "Integer"
    return False, "Word"


def frame_temp_bytes(slots: Sequence[ParamSlot]) -> Optional[int]:
    """Stack bytes TPC reserves for value-string temporaries.

    A by-value string parameter is copied into a callee-side
    temporary sized maxlen + 1, rounded up to even (probes FRM
    in probes/py/frm_probe.py and STRCAP in
    probes/py/strcapframe_probe.py: open strings take 256,
    `string[20]` takes 22, `string[12]` takes 14); every other
    slot kind (`var`, scalars, LongInt, hidden results)
    reserves nothing beyond its own stack slot. Returns None
    for hidden string results (their frame share is unprobed):
    callers decline those spans instead of guessing a frame
    size.
    """
    total = 0
    for slot in slots:
        if slot.is_var or slot.is_link or slot.is_result:
            continue
        if slot.typename != "string":
            continue
        if slot.capacity is None:
            total += 256
        else:
            total += (slot.capacity + 2) // 2 * 2
    return total


def _hole_covering_args(push_shapes: Sequence[Tuple[Tuple[str, int], ...]],
                         base: int, top: int, cursor: int,
                         hole_end: int) -> List[Tuple[int, str]]:
    """Slot kinds tiling an unaccessed hole, else [].

    Lays each parsed site's push shapes from the top down
    (first pushed sits highest) and tiles `[cursor,
    hole_end)`: the kind list when caller arguments cover
    it exactly at every site, with at least one site - each
    4-byte far argument is one Pointer, each 2-byte word
    argument one Word (kind mismatches never move bytes,
    and the caller-push check below still guards the
    total). Anything else - partial cover, mixed sequences
    across sites, or no parsed site at all - is []
    (absence of evidence is not evidence; the totals check
    below still guards the span). Callers supply only
    fully-validated parses (each total already equaled the
    callee's `ret` when parsed).
    """
    seqs: List[List[Tuple[int, str]]] = []
    for shapes in push_shapes:
        hi = top
        covered: List[Tuple[int, int, str]] = []
        ok = True
        for kind, count in shapes:
            lo = hi - count * 2
            if hi <= cursor or lo >= hole_end:
                hi = lo
                continue
            if lo < cursor or hi > hole_end:
                ok = False
                break
            if kind == "far" and count == 2:
                covered.append((lo, hi, "Pointer"))
            elif kind == "word" and count == 1:
                covered.append((lo, hi, "Word"))
            else:
                ok = False
                break
            hi = lo
        if hi != base or not ok:
            return []
        covered.sort()
        end = cursor
        seq: List[Tuple[int, str]] = []
        for lo, hi, kind in covered:
            if lo != end:
                return []
            seq.append((hi - lo, kind))
            end = hi
        if end != hole_end:
            return []
        seqs.append(seq)
    if not seqs or any(s != seqs[0] for s in seqs):
        return []
    return seqs[0]


def recover_params(body: List[Insn], ret_bytes: int, far: bool,
                   pushes: List[int],
                   variables: Dict[int, Tuple[str, str]],
                   helpers: Dict[int, HelperShape],
                   push_shapes: Optional[List[Tuple[Tuple[str, int], ...]]] = None,
                   ) -> Tuple[Optional[Tuple[ParamSlot, ...]], str]:
    """Recover a parameter list from frame accesses and call sites.

    `body` holds the span body (frame and epilogue excluded),
    `ret_bytes` the callee-popped total, `far` the `retf` form,
    `pushes` each observed call site's pushed argument bytes,
    and `variables`/`helpers` name global counterparts and
    runtime-helper fingerprints for consumer analysis. An
    optional `push_shapes` carries each fully-validated
    call site's parsed push shapes in push order; only a
    unanimous far-pointer cover sizes a 4-byte hole
    (spelled Pointer). Returns
    the slots in declaration order (highest offset first) plus
    a reason; None with a reason declines.

    Slot tiling is exact: far pointers and longints take 4,
    reals 6, scalars one 2-byte slot each (a byte lives at the
    slot's even base, the high byte is padding), and the slots
    must tile `[base, base + ret_bytes)` with base 4 (near) or
    6 (far). A `[base]` slot loaded to si/di and dereferenced
    via ss: is a plain Word parameter, not a skipped static
    link: the machine code cannot record nesting, and a flat
    procedure with the Word declared reproduces the pushes
    and the `ret N` exactly, while skipping it drops the
    callee cleanup (observed: four `push bp` call sites
    against a `ret 2` tail).
    Kinds come from access patterns: a far slot copied from
    with the length-driven string idiom (`lds`, `lodsb`,
    `rep movsb`) is a value string (capacity from a length
    clamp, else open) - a constant-count block copy is a
    plain Pointer instead; one written through (`les` +
    `es:` stores, or passed to a string/file helper) is a
    `var` of the accessed width (string/file by helper, else
    scalar); paired halves with long context (longint global
    counterpart, adc/sbb chains, dx:ax pair pushes) are a
    LongInt, else two words; `cdq` sources and signed-compare
    feeds are Integer, else Word; bytes default Byte (Char/
    Boolean only with literal/compare evidence). A far slot
    outside the `ret` range feeding a copy-out is a hidden
    string-function result (frame-reclaimed, not popped).
    Anything else - gaps (a 4-byte hole with unanimous
    caller far-push cover excepted), overlaps, opaque far
    slots with no helper-typed consumer, 6-byte slots without
    real context, accesses past the popped range, caller
    pushes disagreeing with `ret_bytes` - declines with its
    reason. Kind
    mismatches never move bytes (slots do that); they only
    rename, so defaults stay conservative.
    """
    base = 6 if far else 4
    top = base + ret_bytes
    # Access inventory: offset -> (max width, positions).
    touched: Dict[int, Tuple[int, List[int]]] = {}
    for pos, ins in enumerate(body):
        for off, width in _bp_operands(ins):
            if off == 0:
                continue
            prev = touched.get(off, (0, []))
            touched[off] = (max(prev[0], width), prev[1] + [pos])
    if any(off < 0 for off in touched):
        # Locals ride the wrapper's own frame; only the
        # parameter range is recovered here.
        pass
    reasons: List[str] = []
    slots: List[ParamSlot] = []
    cursor = base
    while cursor < top:
        if cursor not in touched:
            # An unaccessed slot is an unused parameter: no
            # instruction reads it, so its kind is
            # unobservable. A lone 2-byte hole still tiles
            # exactly (TPC packs parameters without padding),
            # and Word is the conservative default (kind
            # mismatches never move bytes - slots do - and
            # the caller-push check below still guards the
            # total). Wider holes, or holes holding odd-offset
            # accesses, stay declined: their size is ambiguous.
            following = [off for off in touched if off > cursor]
            hole = min(following + [top]) - cursor
            odd_inside = any(off % 2 for off in touched
                             if cursor <= off < cursor + hole)
            if hole == 2 and not odd_inside:
                slots.append(ParamSlot(cursor, 2, False, "Word",
                                       None, False, False))
                reasons.append(f"unused@{cursor}")
                cursor += 2
                continue
            covered = _hole_covering_args(push_shapes or [], base,
                                          top, cursor, cursor + hole) \
                if push_shapes else []
            if covered and not odd_inside:
                # Caller-sized hole: no instruction reads it,
                # but every agreeing parsed call site pushes
                # arguments tiling it exactly (far pointers
                # spell Pointer, words spell Word - an unused
                # string would still reserve its temporary, so
                # these shapes are the only claims this rule
                # makes; TPC packs parameters without padding,
                # and the caller-push check below still guards
                # the total).
                for size, kind in covered:
                    slots.append(ParamSlot(cursor, size, False,
                                           kind, None, False, False))
                    reasons.append(f"unused-ptr@{cursor}"
                                   if kind == "Pointer"
                                   else f"unused@{cursor}")
                    cursor += size
                continue
            return None, f"unaccessed slot at +{cursor}"
        width, positions = touched[cursor]
        if width >= 4 or (cursor + 4 <= top
                          and cursor + 2 not in touched
                          and any(cursor < off < cursor + 4
                                  for off in touched)):
            # A 4-byte slot: far pointer or longint halves.
            slot = _classify_far_slot(
                body, cursor, variables, helpers, reasons)
            if slot is None:
                return None, reasons[-1] if reasons else \
                    f"opaque far slot at +{cursor}"
            slots.append(slot)
            cursor += 4
            continue
        if width == 2 and cursor + 6 <= top and all(
                o in touched for o in (cursor, cursor + 2, cursor + 4)):
            # A possible 6-byte real: needs real context,
            # else three plain words below.
            real = _classify_real_slot(
                body, cursor, variables, helpers)
            if real is not None:
                slots.append(real)
                reasons.append(f"real@{cursor}")
                cursor += 6
                continue
        if width == 2 and cursor + 4 <= top and cursor + 2 in touched \
                and touched[cursor + 2][0] == 2:
            # Paired halves: longint with long context, else
            # two independent words.
            long = _classify_long_pair(
                body, cursor, variables)
            if long is not None:
                slots.append(long)
                reasons.append(f"long@{cursor}")
                cursor += 4
                continue
        kind = _classify_scalar_slot(body, cursor, touched)
        if kind is None:
            return None, f"unresolved scalar at +{cursor}"
        slots.append(ParamSlot(cursor, 2, *kind))
        reasons.append(f"{kind[1]}@{cursor}")
        cursor += 2
    if cursor != top:
        return None, f"slots overshoot +{top}"
    # Hidden string-function result: a far slot past the popped
    # range feeding a copy-out. Found before push validation:
    # its 4 bytes ride every call site outside `ret N`.
    for off in sorted(touched):
        if off < top or touched[off][0] < 4:
            continue
        _, positions = touched[off]
        for pos in positions:
            if body[pos].mnemonic not in ("lds", "les"):
                continue
            hit = _string_copy_at(body, pos, len(body), helpers)
            if hit is not None and hit[0] == "out":
                slots.append(ParamSlot(off, 4, False, "string",
                                       None, False, True))
                reasons.append(f"result@{off}")
                break
    for total in pushes:
        want = ret_bytes + (4 if any(s.is_result for s in slots) else 0)
        if total != want and total != ret_bytes:
            return None, \
                f"caller pushes {total} != ret {ret_bytes}"
    slots.sort(key=lambda s: -s.offset)
    return tuple(slots), "; ".join(reasons)


_FLOW_OPS = frozenset((
    "call", "lcall", "jmp", "ja", "jae", "jb", "jbe", "jc",
    "je", "jg", "jge", "jl", "jle", "jna", "jnae", "jnb",
    "jnbe", "jnc", "jne", "jng", "jnge", "jnl", "jnle",
    "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo",
    "js", "jz", "loop", "loope", "loopne", "ret", "retf",
    "lret", "iret",
))


def _call_push_total(code: Sequence[Insn], n: int, far: bool = False) -> int:
    """Pushed argument bytes feeding the call at `n` (shared counter).

    Counts every `push` since the previous control-flow break
    (call/jump/loop/return, up to 40 instructions back) - arg
    setup interleaves computes (mul, cwde, far pointer loads),
    so a contiguous-push run undercounts (probe PARAM and
    observed sites). A same-segment far call
    synthesizes its return address with a `push cs`
    immediately before the call; that 2 bytes is not an
    argument and is subtracted (a `push cs` feeding a far
    pointer argument is always followed by its offset push,
    never immediately by the call). The walk also stops at
    the frame head (`mov bp, sp`): pushes at or below it
    belong to the caller's own frame setup (its saved bp),
    never to this call's arguments.
    """
    total, k, steps = 0, n - 1, 0
    while k >= 0 and steps < 40:
        if code[k].mnemonic in _FLOW_OPS:
            break
        if code[k].raw == b"\x89\xE5":
            break
        if code[k].mnemonic == "push":
            total += 2
        k -= 1
        steps += 1
    if far and n >= 1 and code[n - 1].text == "push cs":
        total -= 2
    return total


def _skip_pushed_args(code: Sequence[Insn], j: int, count: int,
                      pops: Callable[[int], Optional[int]],
                      budget: List[int]) -> Optional[int]:
    """Index below `count` pushed bytes, else None.

    Backward helper for chain-aware push counting: skips the
    pushed arguments a known call consumed (computes between
    pushes ignored, nested calls skipped by their own pops
    recursively). Jumps, returns, unknown calls, and the
    stream start end the walk (None): the bytes below belong
    to another path or an unmodeled convention. `budget`
    caps total visited instructions (hang guard, not a
    semantic limit).
    """
    need = count
    while need > 0:
        if budget[0] <= 0 or j < 0:
            return None
        budget[0] -= 1
        ins = code[j]
        if ins.mnemonic == "push":
            need -= 2
            j -= 1
        elif ins.mnemonic in ("call", "lcall"):
            sub = pops(j)
            if sub is None:
                return None
            inner = _skip_pushed_args(code, j - 1, sub, pops, budget)
            if inner is None:
                return None
            j = inner
        elif ins.mnemonic in _FLOW_OPS:
            return None
        else:
            j -= 1
    return j if need == 0 else None


def _chain_push_total(code: Sequence[Insn], n: int, ret: int,
                      far: bool = False,
                      pops: Optional[Callable[[int], Optional[int]]] = None
                      ) -> int:
    """Pushed argument bytes feeding the call at `n`, chain-aware.

    Backward exact-peels `ret` bytes: every `push` counts 2
    (computes ignored, like `_call_push_total`), and calls
    with known pops are skipped past their consumed args
    instead of stopping the walk - a chain-split argument
    (`push A1`, balanced call, `push A2`) and persisting
    residue (a callee that pops less than its callers
    pushed, like the str_append dest or a hidden string
    result) both resolve exactly, where the flow-break rule
    undercounts. Unknown calls, jumps, returns, and loops
    still stop it (today's rule), as does the stream start;
    anything short of `ret` returns short, and only an exact
    `ret` validates downstream. Without `pops` every call
    stops it, exactly like `_call_push_total` except for the
    wider walk bound (400, hang-guarded - chain residue
    spans farther than one setup run).
    """
    k = n - 1
    if far and n >= 1 and code[n - 1].text == "push cs":
        # Manual-far synthesis, not an argument (shared rule
        # with `_call_push_total`).
        k = n - 2
    total = 0
    budget = [400]
    while total < ret and k >= 0 and budget[0] > 0:
        budget[0] -= 1
        ins = code[k]
        if ins.mnemonic == "push":
            total += 2
            k -= 1
        elif ins.mnemonic in ("call", "lcall"):
            sub = pops(k) if pops is not None else None
            if sub is None:
                break
            nxt = _skip_pushed_args(code, k - 1, sub, pops, budget)
            if nxt is None:
                break
            k = nxt
        elif ins.mnemonic in _FLOW_OPS:
            break
        else:
            k -= 1
    return total


def param_slot_name(index: int) -> str:
    """Pascal name of the index-th recovered parameter (shared).

    Declaration order is the slots sorted by descending bp
    offset (the first pushed sits highest): A0 names the
    first declared, which TPC places highest. Both backends
    spell the same names so headers and uses agree.
    """
    return f"A{index}"


def param_decl_text(slots: Tuple[ParamSlot, ...],
                    const_strings: bool = False,
                    string_aliases: Optional[Dict[int, str]] = None
                    ) -> str:
    """`(A0: ...; ...)` header for declarable slots, else "".

    Static-link and hidden-result slots never declare (the
    link is implicit, the result rides the frame teardown);
    `string[N]` carries its clamped capacity, `var` its
    prefix. Empty when nothing declares. `const_strings` spells
    value strings `const`: a `begin` procedure with a value
    string copies it into a local in its own prologue
    (probes/py/asmparam_probe.py), which the original body
    already carries as raw bytes, while a `const` string is
    passed as the same far pointer and copies nothing.
    `string_aliases` maps a capacity to a declared named type:
    inline `string[N]` parameters are Error 89, so a unit
    header spells the alias instead
    (probes/py/strcapframe_probe.py, both toolchains).
    """
    items = []
    for index, slot in enumerate(slots):
        if slot.is_link or slot.is_result:
            continue
        if slot.typename == "string" and slot.capacity is not None \
                and string_aliases and slot.capacity in string_aliases:
            typename = string_aliases[slot.capacity]
        else:
            typename = f"{slot.typename}" \
                f"{f'[{slot.capacity}]' if slot.capacity else ''}"
        pre = "var " if slot.is_var else (
            "const " if const_strings and slot.typename == "string"
            else "")
        items.append(f"{pre}{param_slot_name(index)}: {typename}")
    return "(" + "; ".join(items) + ")" if items else ""


def recover_pre_entry_params(
        pre_entry: bytes, relocs: Set[int],
        helpers: Dict[int, HelperShape],
        variables: Dict[int, Tuple[str, str]],
        main_body: Sequence[Insn],
        ) -> Dict[int, Tuple[Tuple[ParamSlot, ...], int]]:
    """Recovered parameters for near `ret N` pre-entry spans (shared).

    Returns span start -> (slots in declaration order, ret
    bytes) for every span the frame gate accepts (`55 89 E5`
    or `enter N,0` head, `5D`/`C9` then `C2 imm16` tail -
    the {$G+} spellings cut identically, probes/py/
    gplusregen_probe.py GPA/GPB) whose accesses tile exactly
    and whose observed call-site pushes (from the main body
    and every sibling span body) agree with `ret N`. Far
    `retf N` spans decline here (no observed pre-entry far
    params); anything else declines span by span, so callers
    keep their own reject reasons.
    """
    located = []
    for start, end in _procedure_spans(pre_entry):
        if not located or start >= located[-1][1]:
            located.append((start, end))
    bodies: Dict[int, List[Insn]] = {}
    tails: Dict[int, Insn] = {}
    for start, end in located:
        full = disassemble(pre_entry[start:end], start,
                           {o for o in relocs if start <= o < end})
        bodies[start] = full
        if full:
            tails[start] = full[-1]
    push_totals: Dict[int, List[int]] = {}
    streams: List[Sequence[Insn]] = [main_body] + list(bodies.values())
    far_of = {s: (t.raw[:1] == b"\xca" and len(t.raw) == 3)
              for s, t in tails.items() if t is not None}
    for stream in streams:
        for n, ins in enumerate(stream):
            if ins.mnemonic == "call" and ins.branch_target in bodies:
                push_totals.setdefault(ins.branch_target, []).append(
                    _call_push_total(stream, n,
                                     far_of.get(ins.branch_target, False)))
    recovered: Dict[int, Tuple[Tuple[ParamSlot, ...], int]] = {}
    for start, end in located:
        full = bodies[start]
        enter = bool(full) and full[0].mnemonic == "enter" \
            and len(full[0].raw) == 4 and full[0].raw[3] == 0
        if len(full) < 4 \
                or not (enter or (full[0].raw == b"\x55"
                                  and full[1].raw == b"\x89\xE5")) \
                or full[-2].raw not in (b"\x5D", b"\xC9") \
                or full[-1].raw[:1] != b"\xC2" \
                or len(full[-1].raw) != 3:
            continue
        ret_bytes = int.from_bytes(full[-1].raw[1:3], "little")
        body = [i for i in full[1 if enter else 2:]
                if i.addr < full[-2].addr]
        slots, _ = recover_params(body, ret_bytes, False,
                                  push_totals.get(start, []),
                                  variables, helpers)
        if slots is not None:
            recovered[start] = (slots, ret_bytes)
    return recovered


def _emit_db(items: List[str], lines: List[str], indent: str, max_line: int) -> None:
    """Append `db` line(s) for items, wrapping at max_line."""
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


def _comment_line(indent: str, text: str, note: str, max_line: int) -> str:
    """`{ <instruction> -- <reason> }` comment, shortened if it would wrap."""
    line = f"{indent}{{ {text} -- {note} }}"
    return line if len(line) <= max_line else f"{indent}{{ {note} }}"


def _trailing_note(code: str, text: str, note: str,
                   max_line: int) -> Optional[str]:
    """`code { <instruction> -- <reason> }`, else None when it cannot fit.

    Notes inside code ride their own line: a standalone comment
    line shifts every following line number (the line_count
    record and $D+ tables). Full `{ text -- note }` first, then
    bare `{ note }`; None when even that exceeds max_line - the
    caller keeps the plain code line (a truncated `{` line would
    unbalance the comment).
    """
    full = f"{code} {{ {text} -- {note} }}"
    if len(full) <= max_line:
        return full
    short = f"{code} {{ {note} }}"
    return short if len(short) <= max_line else None


@dataclass
class _Line:
    """One emitted source line plus its Error 124 statement-metric facts.

    TPC 7.0 rejects a statement part whose metric exceeds 32759 with
    Error 124; the metric is emitted bytes + 1.5 per non-comment line +
    1.9 per label definition + 2 per reference to a label defined later
    + 2 per short backward jump (a jump opcode 0x70-0x7F/0xE0-0xE3/0xEB
    referencing a label defined earlier - probes 12, 18, 19 in
    docs/analysis-log.md). `defs`/`refs` hold label targets.
    """
    text: str
    nbytes: int = 0
    is_comment: bool = False
    defs: Tuple[int, ...] = ()
    refs: Tuple[int, ...] = ()
    insn: Optional[Insn] = None
    span: Optional[Tuple[int, int]] = None   # pre-entry byte range the
                                            # line covers, for chunking
    call_to: Optional[int] = None           # emit `text` as a Pascal
                                            # procedure call outside the
                                            # surrounding asm block (see
                                            # _piece_entries)
    stmt: bool = False                      # emit `text` as a Pascal
                                            # statement outside the
                                            # surrounding asm block (see
                                            # _asm_block)
    frame: Optional[Tuple] = None           # whole-shell splice (see
                                            # _splice_pre_entry_unit_spans):
                                            # (needs check, var decls)
    plain: bool = False                     # the piece holding this line
                                            # is emitted as a plain
                                            # procedure, so TPC
                                            # regenerates its frame and
                                            # epilogue (see _plain_spans)
    plabel: bool = False                    # a Pascal label definition
                                            # (`  Lxxxx:`): breaks asm
                                            # blocks like a statement so
                                            # a cross-block jump can
                                            # target it (see
                                            # _try_pascal_label)
    cont: bool = False                      # continuation of the previous
                                            # Pascal statement (a folded
                                            # header): emits as Pascal
                                            # text without opening or
                                            # closing an asm block (see
                                            # _asm_block)
    site: Optional[int] = None              # original address of the
                                            # converted shape heading
                                            # this line (a goto-dispatch
                                            # head): lets the splitter
                                            # name the conversion to
                                            # dissolve when its far edge
                                            # pins the only cut (see
                                            # _BlockedByFarGoto)
    extra_cost: float = 0.0             # carried metric of fused-away
                                            # lines, so statement parts
                                            # split exactly as before
                                            # (see _fuse_and_ifs)
    and_parts: Tuple[str, ...] = ()     # conjuncts of a fused `and`
                                            # header (see _fuse_and_ifs);
                                            # empty means a simple header
    shape_insns: Optional[Tuple[Insn, ...]] = None
                                            # the instructions a
                                            # trivial-shape statement
                                            # replaced; dissolved back
                                            # to asm in spans with no
                                            # other statement (see
                                            # _unshape_asm_only_span_stmts)
    twin_insns: Optional[Tuple[Insn, ...]] = None
                                            # the header a numeric
                                            # goto twin stands for; a
                                            # twin no fusion consumed
                                            # renders back as these
                                            # (see _dissolve_twins)
    jump_target: Optional[int] = None       # a db-fallback transfer's
                                            # target (see
                                            # _goto_jmp_merge_at): the
                                            # comment spelling of it
                                            # disappears under
                                            # `comments = no`, so the
                                            # merge must not depend on
                                            # note text


# Opcodes whose backward label reference TPC charges 2 metric units
# for (probes PJP200/PJL200/PJE200: every short-jump opcode is
# charged; near jmp E9 and call E8 backward are not - probe D100).
_SHORT_JUMP_OPS = frozenset([*range(0x70, 0x80), 0xE0, 0xE1, 0xE2, 0xE3,
                              0xEB])


def _item_size(item: str) -> int:
    """Bytes one `db` item emits: a hex byte is 1, a literal its characters."""
    if item.startswith("'"):
        # quotes are syntax, '' inside is one byte; the count must skip the
        # outer pair, or a literal of quotes alone reports zero bytes
        return len(item) - 2 - item[1:-1].count("''")
    return 1


def _emit_db_lines(items: List[str], indent: str, max_line: int) -> List[Tuple[str, int]]:
    """`db` line(s) for items, wrapped at max_line, each with its byte count."""
    return [(text, size) for text, size, _ in _emit_db_spans(items, indent, max_line, 0)]


def _emit_db_spans(items: List[str], indent: str, max_line: int, start: int
                   ) -> List[Tuple[str, int, Tuple[int, int]]]:
    """`db` line(s) for items, wrapped at max_line: each with its byte
    count and its [start, start + size) span over the covered bytes."""
    out: List[Tuple[str, int, Tuple[int, int]]] = []
    line = indent + "db"
    size = 0
    for item in items:
        addition = (" " if line.endswith("db") else ", ") + item
        if len(line) + len(addition) > max_line:
            out.append((line, size, (start, start + size)))
            start += size
            line = indent + "db " + item
            size = _item_size(item)
        else:
            line += addition
            size += _item_size(item)
    if not line.endswith("db"):
        out.append((line, size, (start, start + size)))
    return out


def _emit_db(items: List[str], lines: List[str], indent: str, max_line: int) -> None:
    """Append `db` line(s) for items, wrapping at max_line."""
    lines.extend(text for text, _ in _emit_db_lines(items, indent, max_line))


def _db_lines(items: List[str], indent: str = "    ", max_line: int = 120) -> List[_Line]:
    """`db` line(s) as metric-bearing _Line records."""
    return [_Line(text, nbytes=size) for text, size in _emit_db_lines(items, indent, max_line)]


_HEX = r"0x[0-9A-Fa-f]+"


def _code_string_uses(insns: List[Insn]) -> Set[int]:
    """Code-segment addresses loaded as far string pointers.

    `mov`/`lea` of a bare immediate into di/si/bx followed by
    `push cs` plus the same register's push: the callee-bound
    far-pointer shape for code-segment literals (probes
    CRT/CRTU plus every unit str_eq site). Decimal and hex
    immediates both count (`mov di, 0` addresses record
    zero); `push ds/ss/es` triples name data-segment
    variables, bracketed `lea` names caller locals, and
    `les`/`lds` name pointer variables - none is a code
    record. Loader fixups change nothing about the use.
    """
    out: Set[int] = set()
    for n, ins in enumerate(insns):
        if ins.mnemonic not in ("mov", "lea") or n + 2 >= len(insns):
            continue
        match = re.fullmatch(r"(di|si|bx), (0x[0-9a-f]+|\d+)",
                             ins.op_str)
        if match is None:
            continue
        reg, src = match.groups()
        seg, off = insns[n + 1], insns[n + 2]
        if seg.text != "push cs" or off.text != f"push {reg}":
            continue
        out.add(int(src, 16) if src[:2] == "0x" else int(src))
    return out


def _direct_references(insns: List[Insn]) -> Set[int]:
    """Addresses an instruction names directly.

    Capstone renders an immediate operand and a register-free
    (direct) memory operand as `0xHEX`; a displacement always
    sits in brackets after a register (`[bx + 0x12]`) and names
    no absolute address, so only bare `0xHEX` operands count.
    """
    out: Set[int] = set()
    for ins in insns:
        for operand in ins.op_str.split(", "):
            if "[" in operand:
                inner = operand[operand.index("[") + 1:operand.rindex("]")]
                if inner.startswith("0x") and re.fullmatch(_HEX, inner):
                    out.add(int(inner, 16))
            elif re.fullmatch(_HEX, operand):
                out.add(int(operand, 16))
    return out


def _string_kind(start: int, text: bytes,
                 referenced: Optional[Set[int]]) -> str:
    """Comment name for one Pascal short-string record.

    A record with a direct code reference to its address is a
    code-referenced string. Otherwise a record whose length byte
    is 01h, that holds a control (1-31) or 127 byte, or that is
    under 80% printable ASCII is only a possible string - all
    three are unlikely but not impossible. Everything else is a
    plain Pascal short string.
    """
    if referenced is not None and start in referenced:
        return "code-referenced Pascal short string"
    printable = sum(1 for byte in text if 0x20 <= byte <= 0x7E)
    if (len(text) == 1
            or any(byte <= 0x1F or byte == 0x7F for byte in text)
            or printable < len(text) * 0.8):
        return "possible Pascal short string"
    return "Pascal short string"


def _pre_entry_segments(data: bytes, code_offsets: Optional[Set[int]] = None):
    """Split pre-entry bytes into string records and gaps; disassemble code gaps.

    Results cache per input (pure function; see _procedure_spans).
    """
    return _pre_entry_segments_cached(data, _frozen(code_offsets))


@lru_cache(maxsize=32)
def _pre_entry_segments_cached(data: bytes,
                               code_offsets: Optional[FrozenSet[int]]):
    """Split pre-entry bytes into string records and gaps; disassemble code gaps.

    Returns (segments, gaps, code_insns): ordered (kind, start, end, payload)
    segments, gap region classification, and the decoded instructions of each
    `code` gap keyed by gap start.
    """
    spans = _procedure_spans(data)
    # A located span owns its bytes: the prologue-anchored span is
    # strong evidence, the length-prefix heuristic is weak, so span
    # bytes are excluded from string detection (this drops the
    # cmp-immediate false positives read as records inside code).
    claimed = {off for start, end in spans for off in range(start, end)}
    if code_offsets:
        claimed |= code_offsets
    # Prefer runs containing code-loaded addresses: a `mov di`
    # plus push arm proves the original code treats the address as data,
    # so a referenced chain outranks an accidental longer one
    # (an analyzed site outranks the length-80 accident).
    # Unreferenced runs keep their existing order (all counts
    # zero), and nothing new is admitted - only re-ranked.
    preferred: Set[int] = set()
    try:
        whole = disassemble(bytes(data), 0,
                            set(code_offsets) if code_offsets else set())
        for pos, ins in enumerate(whole):
            if ins.mnemonic == "mov" and ins.raw[:1] == b"\xbf" \
                    and len(ins.raw) == 3 and not ins.reloc \
                    and pos + 1 < len(whole) \
                    and whole[pos + 1].mnemonic == "push":
                preferred.add(int.from_bytes(ins.raw[1:3], "little"))
    except Exception:
        preferred = set()
    # A gap between two located spans (or ahead of the first) that
    # tiles exactly into non-empty length-prefixed records is a
    # compiler-pooled literal run, however short the records are:
    # TPC pools the literals ahead of the procedure that names them,
    # so the bytes up to a span's prologue are its records. Their
    # starts anchor the string detector, which would otherwise read
    # the short ones as instructions that straddle the next
    # prologue (the table thresholds want 20 bytes or 12 characters).
    anchored: Set[int] = set()
    previous = 0
    for start, end in spans:
        pos = previous
        gap_starts: List[int] = []
        while previous < start and pos < start:
            count = data[pos]
            if pos + 1 + count > start:
                gap_starts = []
                break
            gap_starts.append(pos)
            pos += 1 + count
        if pos == start and gap_starts:
            anchored.update(gap_starts)
        previous = max(previous, end)
    segments: List[Tuple[str, int, int, object]] = []
    pos = 0
    for run_start, strings in _pascal_string_runs(
            data, claimed, preferred, anchored or None):
        if run_start > pos:
            segments.append(("gap", pos, run_start, None))
        for string_start, text in strings:
            segments.append(("string", string_start, string_start + len(text) + 1, text))
        last_start, last_text = strings[-1]
        pos = last_start + len(last_text) + 1
    if pos < len(data):
        segments.append(("gap", pos, len(data), None))

    def _classify_region(start: int, end: int) -> str:
        """Heuristic classification of a pre-entry byte range."""
        if start >= end:
            return "empty"
        relocs = code_offsets or set()
        # Relocation fixup density
        reloc_count = sum(1 for off in relocs if start <= off < end - 1)
        if reloc_count * 2 >= (end - start):
            return "relocation fixups"
        # Majority of the range lies inside a located procedure span.
        covered = sum(max(0, min(end, b) - max(start, a)) for a, b in spans)
        if covered * 2 >= end - start:
            return "code"
        # Remaining regions are gaps between records the string detector
        # already rejected and no procedure covers: nothing here qualifies
        # as likely strings and there is no evidence of code.
        return "unclassified"

    gaps = {start: (end, _classify_region(start, end))
            for kind, start, end, _ in segments if kind == "gap"}
    code_insns = {start: disassemble(data[start:end], start, set(code_offsets or ()))
                  for start, (end, kind) in gaps.items() if kind == "code"}
    return segments, gaps, code_insns


def _label_placeable(segments, gaps, code_insns, target: int) -> bool:
    """Can a label be emitted at `target` inside this listing?

    String records and data gaps split at any byte offset; a code gap only
    offers instruction starts (a label cannot sit in the middle of an
    instruction line).
    """
    for kind, start, end, _ in segments:
        if start <= target < end:
            if kind != "gap" or gaps[start][1] != "code":
                return True
            return any(i.addr == target for i in code_insns[start])
    return False


def _unshape_asm_only_span_stmts(pre_items: List[_Line],
                                  data: bytes, labels: Dict[int, str],
                                  system_seg: Optional[int],
                                  far_names: Optional["SystemSymbols"],
                                  plain: Set[int],
                                  code_units: Optional[
                                      Dict[int, Tuple[str, str]]] = None,
                                  unit_entries: Optional[
                                      Dict[int, Dict[int, str]]] = None
                                  ) -> List[_Line]:
    """Dissolve shape statements that would flip an asm-only span.

    A statement makes its piece a `begin...end` procedure (see the
    mode decision in the main text assembly); an `assembler;`
    piece holds no Pascal statements, so a piece that would stay
    assembler without the trivial-shape families must not gain
    its first statement from them: the mode flip re-encodes the
    piece's asm-local labels as Pascal ones, which turns every
    short jump into a near jump (a head piece holding one
    byte-store site would grow by 16 bytes; pieces carrying
    statements already are unaffected). A
    shape line (see `_Line.shape_insns`) inside a span that holds
    no other statement and outside the plain set renders back as
    its instructions, exactly as the fallback arm would have.
    """
    spans = _procedure_spans(data)

    def span_of(addr: int) -> Optional[Tuple[int, int]]:
        for s0, s1 in spans:
            if s0 <= addr < s1:
                return (s0, s1)
        return None

    flips: Set[Tuple[int, int]] = {s for s in spans if s[0] in plain}
    for line in pre_items:
        if not line.stmt or line.shape_insns is not None \
                or line.span is None:
            continue
        containing = span_of(line.span[0])
        if containing is not None:
            flips.add(containing)
    out: List[_Line] = []
    for line in pre_items:
        containing = span_of(line.span[0]) if line.span is not None \
            else None
        if line.shape_insns is not None and containing not in flips:
            for i in line.shape_insns:
                # Mirror the fallback arm: a note-bearing transfer
                # (a far reloc that cannot assemble) dissolves to
                # its db bytes, a bundled-segment call keeps the
                # linkable asm spelling, everything else is a
                # plain asm line.
                note = db_note(i, labels, system_seg, far_names)
                if note is not None and i.far_call is None:
                    pieces = _data_fallback(i, span=(i.addr, i.end))
                    trailed = _trailing_note(pieces[0].text, i.text,
                                             note, 120)
                    if trailed is not None:
                        pieces[0] = replace(pieces[0], text=trailed)
                    out.extend(pieces)
                    continue
                bundled = i.far_call is not None and code_units \
                    and i.far_call[0] in code_units
                refs = ((i.branch_target,)
                        if i.branch_target is not None
                        and i.branch_target in labels else ())
                # A bundled far call names its unit entry exactly as
                # the fallback arm does: the bare `TPDRxxxx + off`
                # form resolves against the segment-base public,
                # which a source unit carries on one of its entries
                # (see _alias_unit_base_publics), not on offset 0.
                out.append(_Line(basm(i, labels, system_seg,
                                      code_units if bundled else None,
                                      far_names,
                                      unit_entries if bundled else None),
                                 nbytes=len(i.raw), refs=refs, insn=i,
                                 span=(i.addr, i.end)))
            continue
        out.append(line)
    return out


def _plain_cond_stop(insns: List[Insn], idx: int, target: int) -> int:
    """Where a plain-piece string compare's structured block ends.

    The near `and`-chain head (`str_eq ; jcc +3 ; jmp JOIN`) runs to
    the transfer's target, every other head to its own jump target
    (the plain arm in _pre_entry_items).
    """
    head = insns[idx + 8] if idx + 8 < len(insns) else None
    if head is not None and head.mnemonic == "jmp" and not head.reloc \
            and head.raw[:1] == b"\xe9" and len(head.raw) == 3 \
            and head.branch_target is not None and head.end == target \
            and head.branch_target > target:
        return head.branch_target
    return target


def _pre_entry_items(data: bytes, indent: str = "    ", max_line: int = 120,
                     code_offsets: Optional[Set[int]] = None,
                     labels: Optional[Dict[int, str]] = None,
                     referenced: Optional[Set[int]] = None,
                     code_units: Optional[Dict[int, Tuple[str, str]]] = None,
                     system_seg: Optional[int] = None,
                     far_names: Optional[Dict[int, str]] = None,
                     writeln: Optional[Dict[int, Tuple[int, int, int]]] = None,
                     literals: Optional[Dict[int, bytes]] = None,
                     text_names: Optional[Dict[int, str]] = None,
                     hoisted: Optional[Set[int]] = None,
                     plain: Optional[Set[int]] = None,
                     unit_entries: Optional[Dict[int, Dict[int, str]]] = None,
                     assign: Optional[Dict[int, Tuple[int, int, int]]] = None,
                     string_names: Optional[Dict[int, str]] = None,
                     mixed: Optional[Dict[int, Tuple[int, int, int, int, int, int]]] = None,
                     int_names: Optional[Dict[int, str]] = None,
                     conds: Optional[Dict[int, Tuple[int, int, int, int, str]]] = None,
                     word_names: Optional[Dict[int, str]] = None,
                     readln: Optional[Dict[int, Tuple[int, int, int, int]]] = None,
                     bareread: Optional[Dict[int, Tuple[int, int]]] = None,
                     files: Optional[Dict[int, Tuple[str, int, int, int]]] = None,
                     byte_names: Optional[Dict[int, str]] = None,
                     long_names: Optional[Dict[int, str]] = None,
                     trivial: Optional[Dict[int, Tuple[str, str, int]]] = None,
                     arrays: Optional[Dict[int, Tuple[str, int]]] = None,
                     chunk_writes: Optional[Dict[int, Tuple[int, int, int]]] = None,
                     chunk_stmts: Optional[Dict[int, Tuple[str, int, tuple]]] = None,
                     chunk_conds: Optional[Dict[int, Tuple[str, int, int]]] = None,
                     chunk_nums: Optional[Dict[int, Tuple[str, str, int, int]]] = None,
                     chunk_assigns: Optional[Dict[int, Tuple[Tuple[str, ...], int, tuple]]] = None,
                     plain_lsubrands: Optional[Dict[int, Tuple[Tuple[str, ...], int, tuple]]] = None,
                     chunk_shapes: Optional[Dict[int, Tuple[Tuple[str, ...], int, tuple]]] = None,
                     exits: Optional[Dict[int, Tuple[int, int]]] = None
                     ) -> List[_Line]:
    """Format pre-entry bytes as metric-bearing _Line records (compilable BASM).

    String records become `db length, 'text'` records; gaps are classified.
    `code` gaps are disassembled and emitted as instructions. `labels` maps
    branch targets to label names: every target inside `data` is placed by
    splitting the record/data run at that offset (code gaps only label
    instruction starts), and branch instructions whose target has no label
    keep their exact bytes as `db` data with an explanatory comment - as do
    undecodable bytes, segment relocations, far transfers, and instruction
    forms TPC does not accept. `referenced` holds addresses named directly
    by code outside `data` (the main block); each string record's comment
    states whether code references it (see _string_kind).

    `writeln` maps a call site's address to its (file offset, literal
    offset, byte length) per disasm.writeln_call, `literals` holds the
    record text behind each literal offset, `text_names` names the
    data-segment Text variables, `hoisted` the records TPC emits itself,
    and `plain` the spans whose piece becomes a plain procedure. Inside
    such a piece a call site whose literal has a known record and whose
    file variable is a known Text becomes a `WriteLn(F, 'x');` statement
    covering the whole 28-byte shape, and its record is dropped from the
    db listing. `assign` maps a string-assignment site's address to its
    (variable offset, literal offset, byte length) per
    disasm.str_const_assign and `string_names` names the data-segment
    string variables; such a site becomes a `G := 'x';` statement
    covering its 19 bytes under the same hoisting rules. `mixed` maps
    a mixed-arity Write site per disasm.write_mixed_call and
    `int_names` names the Integer variables; such a site becomes a
    five-argument `Write(...);` statement covering its 67 bytes.
    `conds` maps a string-compare site's address to its (variable
    offset, literal offset, jump target, byte length, condition) per
    disasm.str_eq_cmp; such a site becomes an `if` statement whose body
    runs to the jump target, keeping unconverted bytes numeric.
    `word_names` maps a data offset to its (Pascal name, kind) for word
    and Integer variables; a constant store there becomes a `G := N;`
    statement exactly as in _body_items. That
    is what lets the procedure be emitted as a plain
    procedure (see _plain_spans): TPC hoists the literal into the code
    segment right before that procedure and re-emits the same three
    helper calls. A call site outside a plain piece stays as data, since
    an `assembler;` procedure rejects a statement outright (Error 36) -
    except file statements (`files` maps a site to its (kind, file
    offset, name offset or Rewrite flag, byte length) per
    disasm.assign_call, disasm.reset_rewrite_call and
    disasm.close_call): Assign names a Text file plus a known
    record, Reset/Rewrite/Close a Text file, each with no jump
    landing inside and the whole shape inside one procedure
    span. Such a site becomes an `Assign`/`Reset`/`Rewrite`/`Close`
    statement wherever it sits; its Assign name joins the hoisted
    set so no db copy doubles the TPC-hoisted literal, and its
    piece emits as a mixed `begin...end` procedure instead.
    `chunk_writes` maps a 1-arg WriteLn site in a non-plain piece
    per `_qualify_writeln_sites`; such a site becomes a
    `WriteLn(F, 'x');` statement wherever it sits (hoisting its
    literal like an Assign name), and its piece emits as a mixed
    `begin...end` procedure instead.
    """
    if not data:
        return []
    segments, gaps, code_insns = _pre_entry_segments(data, code_offsets)
    if referenced is None:
        referenced = set()
    # Code inside the pre-entry area references records directly too.
    referenced = referenced | _direct_references(
        [i for insns in code_insns.values() for i in insns])
    if labels is None:
        labels = {i.branch_target: f"@L{i.branch_target:04X}"
                  for insns in code_insns.values() for i in insns
                  if i.branch_target is not None
                  and 0 <= i.branch_target < len(data)
                  and _label_placeable(segments, gaps, code_insns, i.branch_target)}
    placed = {t for t in labels if 0 <= t < len(data)
              and _label_placeable(segments, gaps, code_insns, t)}
    lines: List[_Line] = []
    placed_done: set = set()
    cond_labeled: set = set()
    cond_targets = {target for _, _, target in (chunk_conds or {}).values()}
    cond_targets |= {target for _, _, _, target, _ in
                     (chunk_nums or {}).values()}

    def put_label(pos: int) -> None:
        if pos in placed and pos not in placed_done:
            placed_done.add(pos)
            lines.append(_Line(f"{indent}{labels[pos]}:", defs=(pos,)))

    def put_note(text: str) -> None:
        if _COMMENTS:
            lines.append(_Line(text, is_comment=True))

    def byte_items(start: int, end: int) -> List[str]:
        return [_data_byte(byte) for byte in data[start:end]]

    def run_db(start: int, end: int, items_for) -> None:
        """Emit data[start:end] as db items, placing labels at every cut."""
        put_label(start)
        cuts = sorted(c for c in placed if start < c < end)
        bounds = [start] + cuts + [end]
        for idx in range(len(bounds) - 1):
            if idx:
                put_label(bounds[idx])
            items = items_for(bounds[idx], bounds[idx + 1])
            cursor = bounds[idx]
            for text, size, span in _emit_db_spans(items, indent, max_line, cursor):
                lines.append(_Line(text, nbytes=size, span=span))
                cursor = span[1]

    for kind, start, end, payload in segments:
        if kind == "string":
            if hoisted and start in hoisted:
                # TPC emits this record itself, hoisted ahead of the
                # procedure that uses it (see _plain_spans), so a db
                # copy here would double it.
                continue
            put_note(f"{{ {_string_kind(start, payload, referenced)} "
                     f"at {start:04X}h }}")

            def record_items(s: int, e: int, start: int = start) -> List[str]:
                # the length byte belongs to the record; payload re-splits by items
                if s == start:
                    return [_data_byte(data[s]), *_db_string_items(data[s + 1:e])]
                return _db_string_items(data[s:e])

            run_db(start, end, record_items)
            continue
        region_kind = gaps[start][1]
        put_note(f"{{ {region_kind} at {start:04X}h..{end:04X}h }}")
        if region_kind != "code":
            run_db(start, end, byte_items)
            continue
        insns = code_insns[start]
        in_plain = bool(plain) and start in plain
        body_limits: List[int] = []

        def fits(stop: int) -> bool:
            # A structured statement must close inside the body it
            # nests in: a nested block that ran past the outer
            # body's end would make TPC retarget the outer jump
            # (the inner `end;` lands past it). Such a site keeps
            # its unstructured form instead.
            return not body_limits or stop <= body_limits[-1]

        def emit_body(pos: int, stop: int) -> int:
            body_limits.append(stop)
            try:
                while pos < len(insns) and insns[pos].addr < stop:
                    pos = emit_one(pos, True)
            finally:
                body_limits.pop()
            return pos

        def emit_one(idx, nested: bool = False):
            """Emit insns[idx]; returns the next index. Appends to lines.

            `nested` re-arms the plain shape families inside a
            structured body a chunk row already committed: the
            chunk's straight-line check vetted every byte of the
            body (no jump, no return), so the plain rows'
            address-keyed shapes self-select exactly the same way
            they do at statement level. Without it, a plain family
            such as the word constant store (`mov word ptr [62h]`)
            strands inside every chunk `if` body and its
            variable stays invisible to readers.
            """
            usable = in_plain or nested
            i = insns[idx]
            if i.addr in cond_targets and i.addr not in cond_labeled:
                # A converted chunk goto's target gains its Pascal
                # label definition here, ahead of whatever line
                # starts it (mirrors body num_goto_targets): the
                # asm-local @L definition still fires below for
                # surviving jumps (stacked labels are legal).
                lines.append(_Line(f"{indent}L{i.addr:04X}:",
                                   defs=(i.addr,), refs=(i.addr,),
                                   plabel=True))
                cond_labeled.add(i.addr)
            put_label(i.addr)
            # A statement can only live in a plain procedure, and only a
            # plain procedure's records are hoisted; every other piece
            # keeps the shape as data (see _plain_spans). Committed
            # structured bodies re-arm it (see the nested note above).
            site = writeln.get(i.addr) if usable else None
            if site is not None and site[0] in text_names \
                    and site[1] in literals:
                file_off, literal, length = site
                lines.append(_Line(f"  WriteLn({_file_argument(text_names[file_off], file_off)}"
                                   f"{_pas_string_literal(literals[literal])});",
                                   nbytes=length, stmt=True,
                                   span=(i.addr, i.addr + length)))
                # The 11 instructions of the shape are consumed here.
                return idx + 11
            asite = assign.get(i.addr) if usable else None
            if asite is not None and asite[0] in string_names \
                    and asite[1] in literals and asite[2] == 0xFF:
                var_off, literal, _, length = asite
                lines.append(_Line(f"  {string_names[var_off]} := "
                                   f"{_pas_string_literal(literals[literal])};",
                                   nbytes=length, stmt=True,
                                   span=(i.addr, i.addr + length)))
                # The 9 instructions of the shape are consumed here.
                return idx + 9
            msite = mixed.get(i.addr) if usable else None
            if msite is not None and msite[0] in text_names \
                    and msite[2] in literals and msite[1] in int_names \
                    and msite[3] in int_names:
                file_off, long1_off, literal, long2_off, char_byte, \
                    length = msite
                lines.append(_Line(f"  Write({_file_argument(text_names[file_off], file_off)}"
                                   f"{int_names[long1_off]}, "
                                   f"{_pas_string_literal(literals[literal])}, "
                                   f"{int_names[long2_off]}, "
                                   f"{_pas_string_literal(bytes([char_byte]))});",
                                   nbytes=length, stmt=True,
                                   span=(i.addr, i.addr + length)))
                # The 30 instructions of the shape are consumed here.
                return idx + 30
            lshit = plain_lsubrands.get(i.addr) \
                if plain_lsubrands else None
            if lshit is not None:
                # Long-sub-Random stores in plain pieces (item 4):
                # the statement pre-rendered at qualify time over
                # the shared long_sub_random_assign shape, consumed
                # by byte length like the arms below.
                statements, length, _ = lshit
                lines.append(_Line(statements[0], nbytes=length, stmt=True,
                                   span=(i.addr, i.addr + length)))
                advance, total = idx, 0
                while advance < len(insns) and total < length:
                    total += len(insns[advance].raw)
                    advance += 1
                if total == length:
                    return advance
            lconst = long_const_assign(insns, idx) if usable else None
            if lconst is not None and lconst[0] in (long_names or {}):
                # LongInt constant init (probe LCONST): two
                # adjacent C7 stores to a joined pair's halves
                # spell `L := N` with the signed 32-bit value.
                # Runs ahead of the word arm: without it the
                # first half-store would render a word line the
                # declaration can no longer back.
                _, value, length = lconst
                lines.append(_Line(
                    f"  {long_names[lconst[0]]} := {value};",
                    nbytes=length, stmt=True,
                    span=(i.addr, i.addr + length)))
                advance, total = idx, 0
                while advance < len(insns) and total < length:
                    total += len(insns[advance].raw)
                    advance += 1
                if total == length:
                    return advance
            whit = word_const_assign(i) if usable else None
            # `_var_name_map` also carries Text, string, and Integer
            # entries for other statements; a word store never targets
            # those, and rendering against one would be wrong, so the
            # kind is checked here exactly as in _body_items.
            if whit is not None and whit[0] in (word_names or {}) \
                    and word_names[whit[0]][1] in ("word", "integer"):
                name, kind = word_names[whit[0]]
                value = whit[1]
                if kind == "integer" and value >= 0x8000:
                    value -= 0x10000
                lines.append(_Line(f"  {name} := {value};",
                                   nbytes=len(i.raw), stmt=True,
                                   span=(i.addr, i.end)))
                return idx + 1
            chit = word_copy(insns, idx) if usable else None
            # Word-to-word copies (probe WC in
            # probes/py/wordcopy_goto_probe.py, the main arith
            # arm's shape): both sides name word/integer
            # globals, like the const arm above.
            if chit is not None:
                dst, src, clen = chit
                dentry = (word_names or {}).get(dst)
                sentry = (word_names or {}).get(src)
                if dentry is not None and sentry is not None \
                        and dentry[1] in ("word", "integer") \
                        and sentry[1] in ("word", "integer"):
                    lines.append(_Line(
                        f"  {dentry[0]} := {sentry[0]};",
                        nbytes=clen, stmt=True,
                        span=(i.addr, insns[idx + 1].end)))
                    return idx + 2
            for copier, namemap in (
                    (byte_copy, byte_names),
                    (dword_copy, long_names)):
                bhit = copier(insns, idx) if usable else None
                # Byte and LongInt copies (probe WC2 in
                # probes/py/wordcopy_goto_probe.py): same
                # raw-copy reading at the other widths.
                if bhit is not None:
                    dst, src, blen = bhit
                    dname = (namemap or {}).get(dst)
                    sname = (namemap or {}).get(src)
                    if dname is not None and sname is not None:
                        lines.append(_Line(
                            f"  {dname} := {sname};",
                            nbytes=blen, stmt=True,
                            span=(i.addr, insns[idx + 1].end
                                  if copier is byte_copy
                                  else insns[idx + 3].end)))
                        return idx + 2 if copier is byte_copy \
                            else idx + 4
            csite = conds.get(i.addr) if usable else None
            if csite is not None and csite[0] in string_names \
                    and csite[1] in literals \
                    and fits(_plain_cond_stop(insns, idx, csite[2])):
                var_off, literal, target, length, cond = csite
                # Near `and`-chain head in a plain piece: the same
                # `str_eq ; jcc +3 ; jmp JOIN` pair as the chunk
                # path's (probes V15/V16): the natural statement runs
                # to the transfer's target and the compiler
                # regenerates the head form.
                head_jmp = insns[idx + 8] if idx + 8 < len(insns) else None
                if head_jmp is not None \
                        and head_jmp.mnemonic == "jmp" \
                        and not head_jmp.reloc \
                        and head_jmp.raw[:1] == b"\xe9" \
                        and len(head_jmp.raw) == 3 \
                        and head_jmp.branch_target is not None \
                        and head_jmp.end == target \
                        and head_jmp.branch_target > target \
                        and not any(other.branch_target == target
                                    for pos2, other in enumerate(insns)
                                    if pos2 != idx + 7) \
                        and any(other.addr == head_jmp.branch_target
                                for other in insns):
                    info = exits.get(head_jmp.branch_target) \
                        if exits else None
                    if info is not None and info[0] <= i.addr < info[1]:
                        # This piece's own regenerated epilogue: the
                        # early-exit spelling lowers to the same pair
                        # (probes YG1/XP1), body unindented.
                        lines.append(_Line(
                            f"  if {string_names[var_off]} {cond} "
                            f"{_pas_string_literal(literals[literal])} "
                            f"then Exit;",
                            nbytes=length + 3, stmt=True,
                            span=(i.addr, i.addr + length + 3)))
                        sub = idx + 9
                        sub = emit_body(sub, head_jmp.branch_target)
                        return sub
                    lines.append(_Line(
                        f"  if {string_names[var_off]} "
                        f"{'<>' if cond == '=' else '='} "
                        f"{_pas_string_literal(literals[literal])} then",
                        nbytes=length + 3, stmt=True,
                        span=(i.addr, i.addr + length + 3)))
                    lines.append(_Line("  begin", stmt=True))
                    sub = idx + 9
                    sub = emit_body(sub, head_jmp.branch_target)
                    lines.append(_Line("  end;", stmt=True))
                    return sub
                lines.append(_Line(f"  if {string_names[var_off]} {cond} "
                                   f"{_pas_string_literal(literals[literal])} then",
                                   nbytes=length, stmt=True,
                                   span=(i.addr, i.addr + length)))
                lines.append(_Line("  begin", stmt=True))
                # The 8 instructions of the shape are consumed here;
                # the body runs to the jump target (see _plain_spans
                # for the safety rules keeping it inside this span).
                sub = idx + 8
                sub = emit_body(sub, target)
                lines.append(_Line("  end;", stmt=True))
                return sub
            rsite = readln.get(i.addr) if (usable and readln) else None
            if rsite is not None and rsite[0] in text_names \
                    and rsite[1] in string_names and rsite[2] == 0xFF:
                file_off, str_off, _, length = rsite
                lines.append(_Line(f"  ReadLn({_file_argument(text_names[file_off], file_off)}"
                                   f"{string_names[str_off]});",
                                   nbytes=length, stmt=True,
                                   span=(i.addr, i.addr + length)))
                # The 11 instructions of the shape are consumed here.
                return idx + 11
            bsite = bareread.get(i.addr) if (usable and bareread) else None
            if bsite is not None and bsite[0] in text_names:
                file_off, length = bsite
                arg = _file_argument(text_names[file_off], file_off)
                statement = f"  ReadLn({arg});" if arg else "  ReadLn;"
                lines.append(_Line(statement,
                                   nbytes=length, stmt=True,
                                   span=(i.addr, i.addr + length)))
                # The 5 instructions of the bare shape are consumed here.
                return idx + 5
            wstmt = chunk_stmts.get(i.addr) if chunk_stmts else None
            if wstmt is not None:
                # Multi-group Write/WriteLn in chunks (item 4): the
                # statement pre-rendered at qualify time, consumed
                # ahead of the 1-arg chunk path below so a full
                # shape always wins over any sub-shape. Long
                # statements fold (see _fold_call); continuations
                # ride along.
                statements, length, _ = wstmt
                lines.append(_Line(statements[0], nbytes=length, stmt=True,
                                   span=(i.addr, i.addr + length)))
                lines.extend(_Line(line, cont=True)
                             for line in statements[1:])
                advance, total = idx, 0
                while advance < len(insns) and total < length:
                    total += len(insns[advance].raw)
                    advance += 1
                if total == length:
                    return advance
            astmt = chunk_assigns.get(i.addr) if chunk_assigns else None
            if astmt is not None:
                # Chunk string assignment (item 4): the statement
                # pre-rendered at qualify time over the shared
                # str_const_assign shape (same bytes the plain
                # path reads as `S := 'lit'`), same advance
                # pattern as chunk writes above.
                statements, length, _ = astmt
                lines.append(_Line(statements[0], nbytes=length, stmt=True,
                                   span=(i.addr, i.addr + length)))
                advance, total = idx, 0
                while advance < len(insns) and total < length:
                    total += len(insns[advance].raw)
                    advance += 1
                if total == length:
                    return advance
            sstmt = chunk_shapes.get(i.addr) if chunk_shapes else None
            if sstmt is not None:
                # Expression statements in chunks (item 4): the
                # statement pre-rendered at qualify time over the
                # shared shapes, same advance pattern as above.
                statements, length, _ = sstmt
                advance, total = idx, 0
                while advance < len(insns) and total < length:
                    total += len(insns[advance].raw)
                    advance += 1
                if total == length:
                    lines.append(_Line(
                        statements[0], nbytes=length, stmt=True,
                        span=(i.addr, i.addr + length),
                        shape_insns=tuple(insns[idx:advance])))
                    return advance
            wcond = chunk_conds.get(i.addr) if chunk_conds else None
            if wcond is not None:
                # String-compare ifs in chunks (item 4): bodies
                # without procedure ends render structured (`if
                # nat then begin ... end;`); the bytes decide the
                # rest (nested and else-carrying bodies compose -
                # the bundle gate fails loudly on any mismatch).
                # Bodies carrying jumps keep the goto form only
                # when unstructured rendering declines below.
                _, length, target = wcond
                # Near `and`-chain head: `str_eq ; je +3 ; jmp JOIN`
                # (the jcc's target is the transfer's own end). The
                # transfer is TPC's compact lowering, emitted exactly
                # when the inverted jcc misses rel8 (probes V15/V16
                # in probes/py/vn_chain_probe.py: fused and nested
                # spellings byte-identical at every size), so the
                # natural statement runs to the transfer's target
                # and the compiler regenerates the head form. It is
                # the only byte-faithful spelling: a Pascal `goto`
                # would shorten (probe nearjmp) and the
                # `jmp near ptr` route carries the label-interplay
                # blocker (see TODO). Verified on the first
                # `db 0E9h` block (join far past its site).
                head_jmp = insns[idx + 8] \
                    if idx + 8 < len(insns) else None
                entry = conds.get(i.addr) if conds else None
                if entry is not None and head_jmp is not None \
                        and entry[0] in string_names \
                        and entry[1] in literals \
                        and head_jmp.mnemonic == "jmp" \
                        and not head_jmp.reloc \
                        and head_jmp.raw[:1] == b"\xe9" \
                        and len(head_jmp.raw) == 3 \
                        and head_jmp.branch_target is not None \
                        and head_jmp.end == target \
                        and head_jmp.branch_target > target \
                        and not any(other.branch_target == target
                                    for pos2, other in enumerate(insns)
                                    if pos2 != idx + 7) \
                        and any(other.addr == head_jmp.branch_target
                                for other in insns) \
                        and fits(head_jmp.branch_target):
                    var_off, literal, _, _, cond = entry
                    info = exits.get(head_jmp.branch_target) \
                        if exits else None
                    if info is not None and info[0] <= i.addr < info[1]:
                        # The transfer lands on this piece's own
                        # regenerated epilogue: `if S = 'x' then
                        # Exit;` lowers to the same pair (probes
                        # YG1/XP1 in probes/py/exit2_probe.py), and
                        # the body keeps its statements unindented.
                        lines.append(_Line(
                            f"  if {string_names[var_off]} {cond} "
                            f"{_pas_string_literal(literals[literal])} "
                            f"then Exit;",
                            nbytes=length + 3, stmt=True,
                            span=(i.addr, i.addr + length + 3)))
                        sub = idx + 9
                        sub = emit_body(sub, head_jmp.branch_target)
                        return sub
                    lines.append(_Line(
                        f"  if {string_names[var_off]} "
                        f"{'<>' if cond == '=' else '='} "
                        f"{_pas_string_literal(literals[literal])} then",
                        nbytes=length + 3, stmt=True,
                        span=(i.addr, i.addr + length + 3)))
                    lines.append(_Line("  begin", stmt=True))
                    sub = idx + 9
                    sub = emit_body(sub, head_jmp.branch_target)
                    lines.append(_Line("  end;", stmt=True))
                    return sub
                sub = idx + 8
                procedural = True
                while sub < len(insns) and insns[sub].addr < target:
                    if insns[sub].mnemonic in \
                            ("ret", "retf", "lret", "iret"):
                        procedural = False
                        break
                    sub += 1
                if procedural and sub < len(insns) \
                        and insns[sub].addr == target and fits(target):
                    entry = conds.get(i.addr) if conds else None
                    if entry is not None and entry[0] in string_names \
                            and entry[1] in literals:
                        var_off, literal, _, _, cond = entry
                        lines.append(_Line(
                            f"  if {string_names[var_off]} {cond} "
                            f"{_pas_string_literal(literals[literal])} "
                            f"then",
                            nbytes=length, stmt=True,
                            span=(i.addr, i.addr + length)))
                        lines.append(_Line("  begin", stmt=True))
                        sub = idx + 8
                        sub = emit_body(sub, target)
                        lines.append(_Line("  end;", stmt=True))
                        return sub
                statement, length, target = wcond
                lines.append(_Line(statement, nbytes=length, stmt=True,
                                   span=(i.addr, i.addr + length),
                                   refs=(target,)))
                advance, total = idx, 0
                while advance < len(insns) and total < length:
                    total += len(insns[advance].raw)
                    advance += 1
                if total == length:
                    return advance
            wnum = chunk_nums.get(i.addr) if chunk_nums else None
            if wnum is not None:
                # Numeric-compare ifs in chunks (item 4): a
                # straight-line body renders structured
                # (`if A rel B then begin ... end;`); a body
                # carrying jumps else renders the taken-meaning
                # goto (`if A rel' B then goto L;`) - a cascade's
                # compares jump straight to the next cascade head,
                # labeled the way the string-con goto rows label
                # theirs.
                header, goto_stmt, length, target, twin_target = wnum
                sub = idx
                total = 0
                while sub < len(insns) and total < length:
                    total += len(insns[sub].raw)
                    sub += 1
                if total == length:
                    first = sub
                    straight = True
                    while sub < len(insns) \
                            and insns[sub].addr < target:
                        ins = insns[sub]
                        if (ins.branch_target is not None
                                and ins.mnemonic not in
                                ("call", "lcall")) \
                                or ins.mnemonic in \
                                ("ret", "retf", "lret", "iret"):
                            straight = False
                            break
                        sub += 1
                    if straight and sub < len(insns) \
                            and insns[sub].addr == target \
                            and fits(target):
                        lines.append(_Line(
                            header, nbytes=length, stmt=True,
                            span=(i.addr, i.addr + length)))
                        lines.append(_Line("  begin", stmt=True))
                        emit_body(first, target)
                        lines.append(_Line("  end;", stmt=True))
                        return sub
                    if goto_stmt is not None:
                        advance, total = idx, 0
                        while advance < len(insns) and total < length:
                            total += len(insns[advance].raw)
                            advance += 1
                        lines.append(_Line(
                            goto_stmt, nbytes=length, stmt=True,
                            span=(i.addr, i.addr + length),
                            refs=(twin_target,),
                            twin_insns=tuple(insns[idx:advance])))
                        if total == length:
                            return advance
            wsite = chunk_writes.get(i.addr) if chunk_writes else None
            if wsite is not None and wsite[0] in text_names \
                    and wsite[1] in literals:
                file_off, literal, length = wsite
                lines.append(_Line(f"  WriteLn({_file_argument(text_names[file_off], file_off)}"
                                   f"{_pas_string_literal(literals[literal])});",
                                   nbytes=length, stmt=True,
                                   span=(i.addr, i.addr + length)))
                advance, total = idx, 0
                while advance < len(insns) and total < length:
                    total += len(insns[advance].raw)
                    advance += 1
                if total == length:
                    return advance
            fsite = files.get(i.addr) if files else None
            if fsite is not None and fsite[1] in text_names \
                    and (fsite[0] != "assign" or fsite[2] in literals):
                kind, file_off, arg, length = fsite
                # File statements always name their file explicitly
                # (there is no implicit form, unlike WriteLn): use
                # the Text variable directly, never _file_argument.
                file_name = text_names[file_off]
                if kind == "assign":
                    statement = (f"  Assign({file_name}, "
                                 f"{_pas_string_literal(literals[arg])});")
                elif kind == "close":
                    statement = f"  Close({file_name});"
                else:
                    statement = (f"  {'Rewrite' if arg else 'Reset'}"
                                 f"({file_name});")
                advance, total = idx, 0
                while advance < len(insns) and total < length:
                    total += len(insns[advance].raw)
                    advance += 1
                if total == length:
                    lines.append(_Line(statement, nbytes=length, stmt=True,
                                       span=(i.addr, i.addr + length)))
                    return advance
            if i.mnemonic == "db":
                run_db(i.addr, i.end, byte_items)
                return idx + 1
            tsite = trivial.get(i.addr) if trivial else None
            if tsite is not None:
                # Trivial far calls to signature-backed unit
                # entries: the shape plus signatures above
                # already proved the name and arity, so the
                # statement spells itself. Established families
                # run first, so any shared head keeps their
                # longer shape; lengths vary (5/8/9), hence the
                # measured advance like the chunk rows.
                name, arg_text, length = tsite
                statement = f"  {name}({arg_text});" if arg_text \
                    else f"  {name};"
                advance, total = idx, 0
                while advance < len(insns) and total < length:
                    total += len(insns[advance].raw)
                    advance += 1
                if total == length:
                    lines.append(_Line(
                        statement, nbytes=length, stmt=True,
                        span=(i.addr, i.addr + length),
                        shape_insns=tuple(insns[idx:advance])))
                    return advance
            if i.far_call is not None and code_units \
                    and i.far_call[0] in code_units:
                # A relocated far transfer into a bundled segment
                # assembles as a linkable inter-segment call, so
                # it stays an instruction instead of becoming data.
                lines.append(_Line(
                    indent + basm(i, labels, system_seg, code_units,
                                  far_names, unit_entries),
                    nbytes=len(i.raw), insn=i, span=(i.addr, i.end)))
                return idx + 1
            note = db_note(i, labels, system_seg, far_names)
            if note is not None:
                mark = len(lines)
                run_db(i.addr, i.end, byte_items)
                if _COMMENTS:
                    # run_db may lead with a label line; the note
                    # trails on the first db line (span-bearing).
                    first = next(
                        idx for idx in range(mark, len(lines))
                        if lines[idx].span is not None)
                    trailed = _trailing_note(lines[first].text, i.text,
                                             note, max_line)
                    if trailed is not None:
                        lines[first] = replace(lines[first], text=trailed)
                if i.branch_target is not None:
                    # A db-fallback transfer keeps its target on the
                    # data lines: the goto/jmp merge must not depend
                    # on the note spelling (see _Line.jump_target).
                    for db_line in lines[mark:]:
                        db_line.jump_target = i.branch_target
                return idx + 1
            refs = ((i.branch_target,) if i.branch_target is not None
                    and i.branch_target in labels else ())
            lines.append(_Line(indent + basm(i, labels, system_seg, None,
                                              far_names),
                               nbytes=len(i.raw),
                               refs=refs, insn=i, span=(i.addr, i.end)))
            return idx + 1
        index = 0
        while index < len(insns):
            index = emit_one(index)
    _fuse_and_ifs(lines, set(), data)
    _fuse_then_begin(lines)
    return lines


def _pre_entry_listing(data: bytes, indent: str = "    ", max_line: int = 120,
                       code_offsets: Optional[Set[int]] = None,
                       labels: Optional[Dict[int, str]] = None,
                       referenced: Optional[Set[int]] = None,
                       code_units: Optional[Dict[int, Tuple[str, str]]] = None,
                       unit_entries: Optional[Dict[int, Dict[int, str]]] = None
                       ) -> List[str]:
    """Format pre-entry bytes as compilable BASM within max_line (see _pre_entry_items)."""
    return [line.text for line in _pre_entry_items(data, indent, max_line,
                                                    code_offsets, labels,
                                                    referenced, code_units,
                                                    unit_entries=unit_entries)]


# Cut a statement part once its metric reaches this, leaving
# headroom below TPC's Error 124 limit of 32760 for the line
# that crosses it and for the close-time overhead (probes
# C1976..C1985: the check at the routine `end;` adds a further
# 24..40 units; the passing part bounds it below 57 for
# composed parts).
_STMT_TARGET = 32700.0

# The main body's own cap. _STMT_TARGET was calibrated on
# piece-shaped content; a merged body tolerates more, because the
# model over-charges body content by ~11%: headroom padding a
# merged body metering ~35.6k put its true cost at ~31.8k against
# the 32.76k envelope (findings in docs/analysis-log.md), so the
# envelope sits at 32700 * 35.6 / 31.8
# ~= 36600 for this content. Far-if content over-charges further:
# folding 24 dispatch rooms metered +705 while true headroom grew
# 54 to 87 nop-statements (the structured ifs cost TPC less than
# the asm lines and forward refs they replace), so the envelope
# carries +200 more for this content class. The raise exposes at
# most ~180 true units (~21 nop-statements at the calibrated
# rate) against 87 measured, a 4x margin; only huge
# bodies approach either cap. Below the cap the split is
# artifactual: two body parts hoist the literal pool once each and
# repeat its records, shifting every body reference that follows.
# Content far past the measured envelope still splits, and the
# bundle gate keeps the last word either way.
_BODY_TARGET = 36800.0

# Charges beyond the byte and per-line terms _Line documents, measured
# with TPC 7.0 probes (build/tmp/stmtmetric[234]_probe.py, findings in
# docs/analysis-log.md 2026-10-05, recalibrated by COSTASM/COSTDB/COSTSTMT
# in 2026-10-09):
#
# - A converted Pascal statement costs more than its emitted bytes and
#   its line: `Gxxxx := N` (6 bytes) meters at 12.05, `Gxxxx := Gyyyy`
#   (6 bytes) at 14.55, a LongInt constant store (12 bytes) at 18.53 -
#   so 4.6 to 7.1 above `bytes + 1.5` depending on the shape.
#   `_STMT_EXTRA` charges the const-assign end; var-var shapes cost
#   more (see the trial-link validation below - the bundle gate
#   trial-links every group, so an undercounted shape fails loudly
#   instead of silently).
# - Every `asm ... end;` run costs 6.06 on top of its lines: one
#   `nop` block meters at 8.557 and a two-`nop` block at 11.046, so
#   2.5 more per extra `nop`. Runs mirror `_asm_block` exactly, so
#   consecutive Pascal statements share one charge.
# - A label definition costs 1.9 over its line (probe COSTLABEL:
#   labeled `nop` pairs meter 5.92 against 2.50 plain, so 3.42
#   per label line, 1.5 of it the line base). Applies to every
#   definition; only label-shaped lines were probed.
# - A string-conditional header costs 18.3 over its base (probes
#   COSTSTRIF/COSTDISTSTR: shared- and distinct-literal variants
#   both threshold at 858, so pools are free and each header
#   meters 38.18 against the 31.9 base). Numeric headers keep
#   their probe-backed 13.0 (probe COSTIF empty-numeric meters
#   21.55 against a 21.7 base - exact).
#
# A part whose metered total fits still trial-links through the
# bundle gate; a part that does not fit splits earlier. Either way
# TPC has the last word, never the estimate.
_STMT_EXTRA = 5.0
_IF_EXTRA = 18.3
_NUMIF_EXTRA = 13.0
_DEF_EXTRA = 1.9


def _cond_extra(stripped: str) -> float:
    """Extra metric charge of an `if` header by its condition kind."""
    if "= '" in stripped or "<> '" in stripped:
        return _IF_EXTRA
    return _NUMIF_EXTRA


# A converted Write/WriteLn statement meters its generated
# code bytes plus a per-argument charge over the generic
# statement terms (probes WLCOST/WLCOST2/4 in build/tmp/:
# a bare `WriteLn;` meters 22.04, and each string argument
# adds 7.51 over its bytes, each long 9.0, each char 5.0 -
# fit on ten shapes, residuals within the bisect error;
# pooled literal bytes meter free, see COSTSTRIF). The
# generic `_STMT_EXTRA` is already charged by _line_cost, so
# the helper returns only the delta beyond it.
_WRITE_ARG_EXTRA = (7.51, 9.0, 5.0)
_WRITE_BASE_EXTRA = 0.54


def _write_extra_cost(
        groups: Tuple[Tuple[str, int], ...]) -> float:
    """Error 124 metric charge of a converted Write/WriteLn
    statement beyond the generic statement terms."""
    counts = {"str": 0, "long": 0, "char": 0, "svar": 0}
    for kind, _ in groups:
        counts[kind] += 1
    return (_WRITE_BASE_EXTRA
            + _WRITE_ARG_EXTRA[0] * (counts["str"] + counts["svar"])
            + _WRITE_ARG_EXTRA[1] * counts["long"]
            + _WRITE_ARG_EXTRA[2] * counts["char"])


_BLOCK_EXTRA = 6.06


def _line_cost(line: _Line, def_index: Dict[int, int], idx: int) -> float:
    """Metric one line adds to its statement part (see _Line docstring).

    Plain instruction lines cost per emitted byte (probes COSTASM:
    1-byte lines meter bytes + 1.5 like data, multi-byte lines
    2.0 + 0.5 per byte); data lines cost bytes + 1.5 (probes
    COSTDB at two widths, exact); bare `begin`/`end;` structure
    lines cost 3.5 each (probe COSTBEGIN: an empty compound
    meters 7.07). Everything else keeps the bytes + 1.5 base.
    """
    if line.is_comment:
        return 0.0                       # comment lines cost nothing (probe KD77)
    stripped = line.text.strip()
    if stripped.startswith("db "):
        cost = line.nbytes + 1.5
    elif line.insn is not None and line.insn.mnemonic != "db":
        cost = 2.0 + 0.5 * line.nbytes
    elif line.stmt and stripped in ("begin", "end;"):
        cost = 3.5
    else:
        cost = line.nbytes + 1.5
    cost += _DEF_EXTRA * len(line.defs)
    if line.stmt and stripped not in ("begin", "end;"):
        if stripped.startswith("if "):
            # Conditional headers cost over generic statements
            # (see the _IF_EXTRA/_NUMIF_EXTRA probe notes above);
            # the or-header first lines ride along.
            cost += _cond_extra(stripped)
        else:
            cost += _STMT_EXTRA       # a Pascal statement, not an asm line
    if line.insn is None and not line.is_comment \
            and stripped != "begin" and stripped.endswith(" begin") \
            and not stripped.startswith("db "):
        # Fused `then begin`: keep metering the dropped bare-`begin`
        # line, so statement parts split exactly as before.
        cost += 3.5
    cost += line.extra_cost
    for target in line.refs:
        if def_index.get(target, len(def_index)) > idx:
            cost += 2.0                  # forward reference: fixup (probe BRAN)
        elif (line.insn is not None and line.insn.raw
                and line.insn.raw[0] in _SHORT_JUMP_OPS):
            cost += 2.0                  # short backward jump (probes 18/19)
    return cost


def _group_metric(group: List[_Line]) -> float:
    def_index: Dict[int, int] = {}
    for idx, line in enumerate(group):
        for target in line.defs:
            def_index[target] = idx
    cost = sum(_line_cost(line, def_index, idx) for idx, line in enumerate(group))
    # Each `asm ... end;` run costs _BLOCK_EXTRA (probe IF124B):
    # the run count mirrors _asm_block exactly (a mark closes the
    # run, any other line opens one), so consecutive Pascal
    # statements share one charge instead of one each. A label
    # before its statement adds no run on its own; the 6.1 over
    # 6.06 measured absorbs that and the comment-only runs.
    runs = 0
    open_block = False
    for line in group:
        if line.call_to is not None or line.stmt or line.plabel:
            open_block = False
        elif not open_block:
            runs += 1
            open_block = True
    return cost + _BLOCK_EXTRA * runs if group else 0.0


def _pascal_label_name(target: int) -> str:
    """Procedure-scoped label for a block-crossing jump target."""
    return f"L{target:04X}"


def _try_pascal_label(items: List[_Line], idx: int,
                      converted: Set[int]) -> bool:
    """Rewrite a block-crossing jump onto a Pascal label; False keeps db.

    A BASM jump may target a procedure-scoped Pascal label across
    `asm...end` statements (probes V1/V2/V3 and LP2 in
    probes/py/label_*_probe.py), while an asm-local `@L`
    reference across statements is Error 82. Caveat, contested
    and re-probed 2026-10-18: TPC emits the SHORTEST encoding for
    a label jump, so a near-written `jmp L` inside ~127 bytes
    becomes EB (probes/py/nearjmp_probe.py); only `jmp near ptr
    L` keeps E9 (probes/py/nearjmp6_probe.py) - hence the
    `shortenable_jump` refusals below still apply to plain
    spellings. Converts only jumps
    (calls cannot target labels) TPC would not re-encode, whose
    target line sits in the same items list: the label prefixes
    that line, every live `@L` reference to the target takes the
    Pascal name, and the orphaned asm-local definition is dropped.
    The target line gains the address in its defs so the splitter
    keeps label and target together. A jump the unit renderer
    already spelled against its Pascal label (no `@L` form ever
    existed) needs no rewrite: when its definition is already in
    the items, the edge resolves the same way instead of
    dissolving to data.
    """
    line = items[idx]
    ins = line.insn
    if ins is None or ins.branch_target is None:
        return False
    if ins.mnemonic in ("call", "lcall"):
        return False
    if shortenable_jump(ins):
        return False
    target = ins.branch_target
    token = f"@L{target:04X}"
    name = _pascal_label_name(target)
    if target in converted:
        # The label exists: render against it. (Marks-phase edges
        # are skipped once converted, so this path only re-renders.)
        if token in line.text:
            line.text = line.text.replace(token, name)
        return True
    if token not in line.text:
        # A span the unit renderer converted names a
        # cross-statement target directly against its Pascal
        # label. When the text already references that name
        # and the items hold its definition, the rendering is
        # final: resolve the edge instead of dissolving the
        # jump to data (whose `db` lines would fragment the
        # renderer's own `asm` block into nested statements).
        if re.search(r"(?<!@)\b%s\b" % re.escape(name),
                     line.text) is not None \
                and any(other.plabel and target in (other.defs or ())
                        for other in items):
            converted.add(target)
            return True
        return False
    # Every live user must be a rewritable jump: calls cannot
    # target labels, and a jump TPC would shorten cannot share
    # the definition. One pass collects the users, locates
    # the target's line (a consumed statement carries its start
    # in span, other instructions keep their address), and
    # notes an existing plabel definition.
    users: List[int] = []
    tpos: Optional[int] = None
    plabel_def = False
    for pos, other in enumerate(items):
        if other.insn is not None and target in (other.refs or ()):
            if other.insn.mnemonic in ("call", "lcall") \
                    or shortenable_jump(other.insn) \
                    or token not in other.text:
                return False
            users.append(pos)
        if tpos is None:
            if other.insn is not None and other.insn.addr == target:
                tpos = pos
            elif (other.call_to is not None or other.stmt) \
                    and other.span is not None \
                    and other.span[0] == target:
                tpos = pos
        if not plabel_def and other.plabel \
                and target in (other.defs or ()):
            plabel_def = True
    if plabel_def:
        # The definition already exists (emitted ahead of the
        # splitter, e.g. forward-goto targets): render against
        # it instead of defining twice (Error 81).
        for pos in users:
            items[pos].text = items[pos].text.replace(token, name)
        items[:] = [other for other in items
                    if not (other.insn is None and not other.stmt
                            and other.call_to is None and not other.is_comment
                            and not other.plabel and other.defs == (target,))]
        converted.add(target)
        return True
    if tpos is None:
        return False
    for pos in users:
        items[pos].text = items[pos].text.replace(token, name)
    # The asm-local definition is now unreferenced: drop it so no
    # dangling `@L` remains.
    items[:] = [other for other in items
                if not (other.insn is None and not other.stmt
                        and other.call_to is None and not other.is_comment
                        and not other.plabel and other.defs == (target,))]
    tpos = next(pos for pos, other in enumerate(items)
                if (other.insn is not None and other.insn.addr == target)
                or ((other.call_to is not None or other.stmt)
                    and other.span is not None
                    and other.span[0] == target))
    items[tpos:tpos] = [_Line(f"  {name}:", defs=(target,),
                              refs=(target,), plabel=True)]
    items[tpos + 1].defs = items[tpos + 1].defs + (target,)
    converted.add(target)
    return True


class _BlockedByFarGoto(Exception):
    """A split cut is pinned by converted far jumps (head addresses).

    A converted `if ... then goto` cannot cross a statement part
    (Pascal labels are procedure-local), so its range admits no cut
    between head and exit. When every cut up to the overflow
    frontier crosses such a range, the split cannot proceed: the
    caller dissolves the named head conversions back to assembler
    bytes and splits again. Bytes never change - only the spelling
    of jumps no single part can carry.
    """

    def __init__(self, addrs: List[int]) -> None:
        super().__init__("split pinned by far goto heads %r" % (addrs,))
        self.addrs = addrs


def _split_statements(items: List[_Line],
                      progress: Optional[Callable[[str], None]] = None,
                      block_extra: float = 0.0,
                      cap: Optional[float] = None
                      ) -> List[List[_Line]]:
    """Cut `items` into statement parts, each within TPC's Error 124 limit.

    A cut may not separate a label definition from one of its references
    (TPC rejects cross-statement label references with Error 82); where a
    cut would, the crossing instruction lines are re-emitted as `db` data
    with their exact bytes, which removes the reference - unless the
    crosser is a jump a Pascal label carries across statements (see
    _try_pascal_label). Conversion fires only at `call_to`/`stmt`
    marks, so `assembler;` bodies (which hold no Pascal statements)
    keep the db form; only `begin...end` procedures gain labels.
    `block_extra` charges each `asm` run the split opens (see
    _group_metric): the main body passes _BLOCK_EXTRA, whose
    fragmentation the line-cost terms alone miss - converted `if`
    structure fragments open blocks without adding bytes, and
    cap-riding parts then fail TPC's close-time check (probes
    IF124/IF124B vs the analyzed body). Piece paths keep 0.0; their
    bounds come from spans and chunks instead. `cap` overrides the
    metric target for one call: the main block passes _BODY_TARGET,
    whose envelope was measured on merged-body content (see there).
    `progress` hears about slow passes (one line per second at most).
    """
    tick = [time.monotonic()]
    passes = [0]
    converted: Set[int] = set()
    # Resolve the cap at call time: tests monkeypatch the module
    # constant, and the default only names it (a plain `target`
    # name would collide with the label loops below).
    stmt_cap = _STMT_TARGET if cap is None else cap

    def note(detail: str = "") -> None:
        now = time.monotonic()
        if progress is not None and now - tick[0] >= 1.0:
            tick[0] = now
            progress(f"  groups: split {len(items)} lines, "
                     f"pass {passes[0]}{detail}")

    def emit_db(idx: int) -> None:
        items[idx:idx + 1] = _data_fallback(
            items[idx].insn, span=items[idx].span, stmt=items[idx].stmt)

    while True:
        passes[0] += 1
        note()
        def_index: Dict[int, int] = {}
        for idx, line in enumerate(items):
            for target in line.defs:
                def_index[target] = idx
        # A `call_to` or `stmt` line closes the asm block at emission (see
        # _asm_block), so it is a hard statement cut: label edges
        # crossing it become data first, exactly as for a metric cut
        # (Error 82: labels are local to one statement part) - unless a
        # Pascal label carries the jump across (see _try_pascal_label).
        marks = [mark for mark, line in enumerate(items)
                 if line.call_to is not None or line.stmt]
        _, crossed = _first_crossed(items, marks, def_index, converted)
        if crossed:
            for idx in sorted(crossed, reverse=True):
                if not _try_pascal_label(items, idx, converted):
                    emit_db(idx)
            continue
        # A plabel the promotions above inserted fragments the
        # surrounding asm run at emission; an asm-local pair it
        # splits apart needs the same carrying, to fixpoint.
        severed = _severed_asm_pairs(items, converted)
        if severed:
            for idx in sorted(severed, reverse=True):
                if not _try_pascal_label(items, idx, converted):
                    emit_db(idx)
            continue
        # forbid[c]..: number of label edges spanning the cut after line c
        forbid = [0] * (len(items) + 1)
        for idx, line in enumerate(items):
            for target in line.refs:
                other = def_index.get(target)
                if other is None or other == idx:
                    continue
                lo, hi = min(idx, other), max(idx, other)
                forbid[lo] += 1
                forbid[hi] -= 1
        # Ranges no cut may enter: converted `if` bodies, whose
        # begin/end pairing a mid-block cut would unbalance. Only
        # non-instruction lines carry refs (see num_cond), so plain
        # jumps keep the db/Pascal-label resolution below.
        ranges = []
        for idx, line in enumerate(items):
            if line.insn is None and line.refs:
                ends = [def_index[target] for target in line.refs
                        if target in def_index]
                if ends and max(ends) > idx:
                    ranges.append((idx, max(ends)))
        # pref[c] counts the label edges spanning the cut before
        # line c, so each candidate cut tests in O(1) (see below).
        pref = [0] * (len(items) + 1)
        for c in range(1, len(items) + 1):
            pref[c] = pref[c - 1] + forbid[c - 1]
        groups: List[List[_Line]] = []
        start = 0
        acc = 0.0
        pending = 0
        blocked_at = None
        open_block = False
        for idx, line in enumerate(items):
            cost = _line_cost(line, def_index, idx)
            if line.stmt or line.call_to is not None or line.plabel:
                open_block = False
            elif not open_block:
                # A run opens where _asm_block opens one; consecutive
                # Pascal statements share the charge.
                cost += block_extra
                open_block = True
            # Cut before a line that would push the part over the
            # target, so no part's metric exceeds it - not even the
            # last part, and not by the overshoot of a large `db`
            # line (a wrapped string line can cost over 80 units).
            # `pending` is the number of label edges spanning the cut
            # after line idx-1, which is where this cut would go.
            if acc + cost > stmt_cap:
                # Latest cut the constraints allow: dodge enclosing
                # converted bodies to the nearest head, and step past
                # label-spanned positions one line at a time. Nearest
                # keeps parts as large as possible; the walk ends at
                # the first span-free head-or-gap past `start`, or at
                # `start` itself when no valid cut exists above it.
                cutpos = idx
                while True:
                    heads = [rs for rs, re in ranges
                             if rs < cutpos <= re and rs > start]
                    if heads:
                        cutpos = max(heads)
                        continue
                    if cutpos <= start or pref[cutpos] == 0:
                        break
                    cutpos -= 1
                if cutpos <= start or pref[cutpos]:
                    blocked_at = idx - 1
                    break
                groups.append(items[start:cutpos])
                start = cutpos
                # Re-accumulate the lines the cut jumped over; the
                # tail below adds the current line itself.
                acc = 0.0
                pending = 0
                open_block = False
                for k in range(cutpos, idx):
                    other = items[k]
                    acc += _line_cost(other, def_index, k)
                    if other.stmt or other.call_to is not None \
                            or other.plabel:
                        open_block = False
                    elif not open_block:
                        acc += block_extra
                        open_block = True
                    pending += forbid[k]
            acc += cost
            pending += forbid[idx]
        if blocked_at is None:
            groups.append(items[start:])
            return groups
        # A label edge blocks the cut: re-emit the crossing references as
        # data (removing those edges) and walk again.
        if not _convert_crossed(items, blocked_at, def_index):
            # Nothing dissolves: name the converted far jumps and
            # whole-range ifs whose ranges reach past the overflow
            # frontier, so the caller can dissolve them at the
            # source and split again. An empty naming still fails
            # loudly below.
            pins = sorted({items[rs].site for rs, re in ranges
                           if rs <= idx < re and rs >= start
                           and items[rs].site is not None})
            if pins:
                raise _BlockedByFarGoto(pins)
            raise RuntimeError("statement split blocked by an irreducible label edge")


def _first_crossed(items: List[_Line], marks: List[int],
                   def_index: Dict[int, int],
                   converted: Optional[Set[int]] = None
                   ) -> Tuple[Optional[int], Set[int]]:
    """First mark crossed by a label edge, and the crossing lines.

    One indexed pass over the label edges replaces a full rescan
    per mark (see _convert_crossed): an edge from idx to other
    crosses exactly the marks m with min(idx, other) < m <=
    max(idx, other), so each edge contributes to its earliest
    such mark and the smallest marked set wins. Identical
    results, one scan. Edges a Pascal label already carries
    (`converted` targets) are resolved - their rendering is final -
    so they never shadow later marks.
    """
    by_mark: Dict[int, Set[int]] = {}
    for idx, line in enumerate(items):
        if line.insn is None or not line.refs:
            continue
        for target in line.refs:
            if converted is not None and target in converted:
                continue
            other = def_index.get(target)
            if other is None:
                continue
            lo, hi = min(idx, other), max(idx, other)
            pos = bisect.bisect_right(marks, lo)
            if pos < len(marks) and marks[pos] <= hi:
                by_mark.setdefault(marks[pos], set()).add(idx)
    if not by_mark:
        return None, set()
    first = min(by_mark)
    return first, by_mark[first]


def _severed_asm_pairs(items: List[_Line],
                        converted: Set[int]) -> List[int]:
    """Indices of jumps an inserted Pascal label splits from their definition.

    A plabel fragments the surrounding `asm` run at emission (see
    _asm_block), so an asm-local `@L` use/def pair with the plabel
    strictly between them would leave the use referencing a
    definition the dead-label drop removes from the other
    fragment (Error 82: `@L` is statement-local, unlike the
    Pascal label that caused the split). New conversions insert
    the first plabels a procedure ever had, exposing pairs that
    previously shared one run. Callers promote each severed
    jump through _try_pascal_label (or dissolve the use to
    data) the same way as mark-crossers; severed near calls
    cannot take a Pascal label, so they always dissolve -
    byte-exact (relative displacement, no relocation), just
    no longer spelled as a call.
    """
    cuts = [idx for idx, line in enumerate(items) if line.plabel]
    if not cuts:
        return []
    defpos: Dict[int, int] = {}
    for idx, line in enumerate(items):
        if line.plabel or line.insn is not None or line.stmt \
                or line.call_to is not None or line.is_comment \
                or line.cont or not line.defs:
            continue
        if re.fullmatch(r"\s*@L[0-9A-Fa-f]+\s*:",
                        line.text) is None:
            continue
        for target in line.defs:
            defpos.setdefault(target, idx)
    severed: List[int] = []
    for idx, line in enumerate(items):
        ins = line.insn
        if ins is None or ins.branch_target is None:
            continue
        target = ins.branch_target
        if target in converted:
            continue
        if f"@L{target:04X}" not in line.text:
            continue
        other = defpos.get(target)
        if other is None or other == idx:
            continue
        lo, hi = min(idx, other), max(idx, other)
        if any(lo < cut < hi for cut in cuts):
            severed.append(idx)
    return severed


def _convert_crossed(items: List[_Line], cut: int, def_index: Dict[int, int]) -> Set[int]:
    """Rewrite instructions whose label reference crosses the cut after `cut` as data.

    Returns the indexes of the rewritten instruction lines.
    """
    crossed = set()
    for idx, line in enumerate(items):
        if line.insn is None or not line.refs:
            continue
        for target in line.refs:
            other = def_index.get(target)
            if other is None:
                continue
            if min(idx, other) <= cut < max(idx, other):
                crossed.add(idx)
    for idx in sorted(crossed, reverse=True):
        ins = items[idx].insn
        items[idx:idx + 1] = _data_fallback(ins, span=items[idx].span,
                                            stmt=items[idx].stmt)
    return crossed


def _data_fallback(ins: Insn, max_line: int = 120,
                   span: Optional[Tuple[int, int]] = None,
                   stmt: bool = False) -> List[_Line]:
    """db lines preserving one instruction's exact bytes.

    Used when an instruction cannot stay assembled: its label
    reference leaves the asm statement (another statement part
    or another chunk procedure), so the reference is dropped and
    the raw bytes are kept as data. The reason trails on the
    first db line (a standalone line would shift line numbering).
    """
    note = "label in another asm statement, emitted as data"
    out = []
    for line in _db_lines([_data_byte(b) for b in ins.raw]):
        line.span = span
        # A line inside a statement-flagged run (the unit renderer's
        # own asm blocks) must stay in it: a non-stmt db line there
        # would open a second, nested `asm`.
        line.stmt = stmt
        out.append(line)
    if _COMMENTS:
        trailed = _trailing_note(out[0].text, ins.text, note, max_line)
        if trailed is not None:
            out[0] = replace(out[0], text=trailed)
    return out


def _chunk_bounds(data: bytes, insns: List[Insn],
                  lo: int = 0, hi: Optional[int] = None) -> List[Tuple[int, int]]:
    """Partition [lo, hi) into RET-aligned assembler-procedure ranges.

    TPC appends a RET byte to every `assembler;` procedure, so a
    range ending on an original RET byte costs nothing: the
    appended byte replaces the source byte instead of shifting
    the code that follows (the ref/pre-entry-chunking branch's
    technique). A cut is clean when no instruction straddles
    it; data bytes cut anywhere. Ranges aim at 12000 bytes and
    stay under 16000; a range with no inner candidate runs to
    hi and is left for the statement splitter.
    """
    if hi is None:
        hi = len(data)
    inside = sorted((i.addr, i.end) for i in insns if i.end > lo and i.addr < hi)
    ends = {e for _, e in inside}

    def clean(cut: int) -> bool:
        if cut <= lo or cut >= hi:
            return cut == hi
        if cut in ends:
            return True
        return not any(a < cut < e for a, e in inside)

    bounds: List[Tuple[int, int]] = []
    start = lo
    while hi - start > 16000:
        end = min(start + 12000, hi - 16000)
        cands = [c for c in range(start + 1, min(start + 16000, hi - 1) + 1)
                 if data[c - 1] == 0xC3 and clean(c)]
        if not cands:
            break
        end = min(cands, key=lambda c: (abs(c - end), c))
        bounds.append((start, end))
        start = end
    bounds.append((start, hi))
    return bounds


def _split_chunks(lines: List[_Line],
                  bounds: List[Tuple[int, int]]) -> List[List[_Line]]:
    """Split pre-entry lines into one list per bound range.

    Lines carry their byte span; notes and label lines carry
    none and flush with the next spanned line, so a label
    always lands with its instruction. A line straddling a
    bound joins by its start: its bytes stay whole in one
    piece (bounds are clean, so this is a safety net only).
    """
    pieces: List[List[_Line]] = [[] for _ in bounds]
    pending: List[_Line] = []

    def home(start: int) -> int:
        for idx, (lo, hi) in enumerate(bounds):
            if start < hi:
                return idx
        return len(bounds) - 1

    for line in lines:
        if line.span is None:
            pending.append(line)
            continue
        piece = pieces[home(line.span[0])]
        piece.extend(pending)
        pending = []
        piece.append(line)
    pieces[-1].extend(pending)
    return pieces


def _tpd_piece_call(target: int, offset: int) -> str:
    """`call TPD_CODE_PREFIX_NN[ + Kh]` text for a piece call.

    Shared by _convert_cross_chunk and the splice P-call
    resolution: a bare call names the piece entry, otherwise
    the const-run offset folds in (probes CALLD/CALLF).
    """
    if not offset:
        return f"    call TPD_CODE_PREFIX_{target:02X}"
    hexs = f"{offset:X}"
    hexs = "0" + hexs if hexs[0] in "ABCDEF" else hexs
    return f"    call TPD_CODE_PREFIX_{target:02X} + {hexs}h"


def _pushes_before(lines: List[_Line], at: int) -> bool:
    """Whether consecutive pushes stand behind `lines[at]` (its arguments).

    The near-call rows' rule at _Line level: pushes emit
    adjacently before their call, so consecutive unclaimed
    ones are arguments a bare call cannot spell, while a
    push separated by other code is a spill belonging to
    that code (claimed lines stop the walk). Comments and
    bare asm-label definitions are not code and never stop
    it; a Pascal label or statement does.
    """
    back = at - 1
    while back >= 0:
        prev = lines[back]
        if prev.is_comment:
            back -= 1
            continue
        if prev.insn is None and not prev.stmt \
                and prev.call_to is None and not prev.plabel:
            back -= 1
            continue
        if prev.insn is not None and prev.insn.mnemonic == "push" \
                and not prev.stmt and prev.call_to is None:
            return True
        return False
    return False


def _piece_call_span(lines: List[_Line], at: int, target: int,
                     addr: int, offset: int,
                     spliced: Optional[Dict[int, int]]
                     ) -> Optional[Tuple[int, int, _Line]]:
    """(lo, hi, line) replacing a bare piece call with Pascal, else None.

    A bare near call to a spliced piece's span start (probe PC1
    in probes/py/piececall_probe.py): the spliced procedure
    enters on the span itself, so a Pascal call compiles to
    the same E8 rel16 the assembler form spells. Only offset-0
    calls qualify (an offset call enters past the procedure
    entry); later pieces stay out (undeclared); consecutive
    pushes behind the call are arguments the bare form cannot
    spell (see _pushes_before); a jump-targeted call keeps
    its bytes (an asm-local label cannot cross into the
    Pascal statement). A call alone in its renderer-owned
    `asm`/`end;` wrapper takes the whole triple; a mid-run
    call stays assembled, as does any other renderer-owned
    line (its wrapper delimiters sit farther out, so a bare
    swap would strand Pascal inside assembler bytes).
    """
    line = lines[at]
    insn = line.insn
    if insn is None or offset != 0 \
            or (spliced or {}).get(addr) != target \
            or line.defs or _pushes_before(lines, at):
        return None
    opener = at - 1 >= 0 and lines[at - 1].text == "  asm" \
        and lines[at - 1].insn is None
    closer = at + 1 < len(lines) and lines[at + 1].text == "  end;" \
        and lines[at + 1].insn is None
    new = _Line(f"  TPD_CODE_PREFIX_{target:02X};",
                nbytes=len(insn.raw), call_to=target, span=line.span)
    if opener and closer:
        return at - 1, at + 2, new
    if not opener and not closer and not line.stmt:
        back = at - 1
        while back >= 0 and lines[back].is_comment:
            back -= 1
        if back >= 0:
            prev = lines[back]
            if prev.insn is None and not prev.stmt \
                    and prev.call_to is None and not prev.plabel \
                    and not prev.is_comment and prev.defs:
                return None
        return at, at + 1, new
    return None


def _convert_cross_chunk(pieces: List[List[_Line]],
                         bases: Optional[Dict[int, int]] = None,
                         starts: Optional[Dict[int, int]] = None,
                         spliced: Optional[Dict[int, int]] = None,
                         ) -> None:
    """Rewrite instructions whose label reference leaves their
    piece as data, in place (see _convert_crossed: a TPC asm
    statement cannot reference another statement's labels,
    and each chunk procedure is its own statement).

    A near call to an earlier piece's entry is the one exception:
    the assembler resolves a declared procedure by name (probe
    CALLD) and folds an offset into its rel16 (probe CALLF), so it
    becomes a real `call TPD_CODE_PREFIX_NN + Kh` line that keeps
    the exact bytes of the data form. The offset is the const run
    the block leads with: the procedure's own entry is the start of
    that run, while the original call enters on the span's first
    instruction. `bases` maps spliced piece indexes to their
    original entry bytes (see _splice_pre_entry_unit_spans):
    spliced pieces drop their const run (the unit statements
    re-pool it), so the surviving lines no longer start there.
    `starts` maps each piece to its entry address as captured
    before _mark_plain drops the plain frame lines (see
    _piece_entries): without it a call to a dropped-frame entry
    matches no surviving line and stays data, and the piece gains
    a `begin` call. A later piece is undeclared at that point and
    stays data, as does a call whose target carries no label.
    """
    home: Dict[int, int] = {}
    piece_start: Dict[int, int] = {}
    for idx, lines in enumerate(pieces):
        starts_here = [line.span[0] for line in lines
                       if line.span is not None]
        if starts_here:
            piece_start[idx] = min(starts_here)
        if starts is not None and idx in starts:
            piece_start[idx] = starts[idx]
        for line in lines:
            for target in line.defs:
                home.setdefault(target, idx)
    # Every span start a piece carries names that piece: a call to
    # any of them (the span's own entry, which carries no label)
    # spells through the piece name plus the offset from the
    # procedure's entry.
    # A spliced piece (see _splice_pre_entry_unit_spans) lost its
    # frame lines, so `spliced` names its span start directly.
    span_home: Dict[int, int] = dict(spliced or {})
    for idx, lines in enumerate(pieces):
        if starts is not None and idx in starts:
            span_home.setdefault(starts[idx], idx)
        for line in lines:
            if line.span is not None:
                span_home.setdefault(line.span[0], idx)
    for idx, lines in enumerate(pieces):
        at = 0
        while at < len(lines):
            line = lines[at]
            insn = line.insn
            # A cross-piece transfer either calls an earlier piece's
            # span start directly (the name route: a span start
            # carries no label to reference) or carries a label
            # reference that leaves its piece (the `refs` route).
            # Only a near call into a declared earlier piece
            # converts to `call TPD_CODE_PREFIX_NN[ + Kh]`;
            # everything else keeps its bytes as data.
            target = None
            addr = None
            is_call = (insn is not None and insn.mnemonic == "call"
                       and insn.raw[:1] == b"\xE8"
                       and insn.branch_target is not None)
            if is_call:
                entry = span_home.get(insn.branch_target)
                if entry is not None and entry != idx:
                    target, addr = entry, insn.branch_target
            leaves = (insn is not None and line.refs
                      and any(home.get(t) is not None
                              and home[t] != idx for t in line.refs))
            if target is None and leaves and len(line.refs) == 1:
                target, addr = home.get(line.refs[0]), line.refs[0]
            # The unit renderer spells a near call to a same-unit span
            # `call near ptr Pxxxx`; main-program pieces carry no such
            # name, so the call either folds to the piece name below
            # or keeps its bytes.
            pseudo = is_call and line.text.lstrip().startswith(
                "call near ptr P")
            if target is None:
                if leaves or pseudo:
                    lines[at:at + 1] = _data_fallback(
                        insn, span=line.span, stmt=line.stmt)
                at += 1
                continue
            base = bases.get(target) if bases is not None else None
            if base is None:
                base = piece_start.get(target)
            offset = addr - base if base is not None else -1
            if target < idx and offset >= 0 and is_call \
                    and insn.branch_target == addr:
                # A line the unit renderer placed inside its own
                # `asm` block keeps its `stmt` flag: dropping it
                # makes _asm_block open a second, nested `asm`.
                piece_call = _piece_call_span(lines, at, target, addr,
                                                offset, spliced)
                if piece_call is not None:
                    lo, hi, new = piece_call
                    lines[lo:hi] = [new]
                    at = lo
                else:
                    lines[at] = _Line(
                        _tpd_piece_call(target, offset),
                        nbytes=len(insn.raw), insn=insn, span=line.span,
                        stmt=line.stmt)
            else:
                lines[at:at + 1] = _data_fallback(insn, span=line.span,
                                                  stmt=line.stmt)
            at += 1


def _procedure_labels(groups: List[List[_Line]]) -> Dict[int, str]:
    """Pascal-label targets defined across emitted groups, in order.

    Each converted cross-block jump (see _try_pascal_label) needs its
    target declared procedure-wide; collect them from the groups that
    form one procedure body.
    """
    found: Dict[int, str] = {}
    for group in groups:
        for line in group:
            if line.plabel:
                for target in line.defs:
                    found.setdefault(target, f"L{target:04X}")
    return found


def _rewrite_exits(group: List[_Line],
                   exits: Dict[int, Tuple[int, int]]) -> None:
    """Spell jumps to the procedure's exit as `Exit`, in place.

    The exits are the regenerated epilogues: a plain piece's
    `pop bp; ret` (see _mark_plain) and the main block's peeled
    glue (see split_main). A `goto` naming one of them - bare or
    as an `if ... then goto L;` row - and `Exit;` compile to the
    same bytes (probes YG1/XP1 in probes/py/exit2_probe.py: both
    lower to the jcc-over-transfer pair into the epilogue), so the
    exit spellings read as early exits and their labels drop
    (see _drop_dead_plabels).
    """
    if not exits:
        return
    for line in group:
        if not line.stmt or not line.refs:
            continue
        for target in line.refs:
            if target in exits:
                line.text = line.text.replace(
                    f"goto L{target:04X};", "Exit;")
                line.refs = tuple(r for r in line.refs if r != target)
                break


def _drop_dead_plabels(group: List[_Line]) -> None:
    """Drop Pascal label definitions no emitted line references, in place.

    Statement conversion consumes the referencing jumps of its
    shapes (condition skips, repeat exits), and chunking turns
    cross-procedure jumpers into db data: either orphans the
    label the splitter placed. Labels are procedure-scoped, so
    only text in this group can reference one (anything wider
    is Error 82); comments never reference labels, and an
    asm-local `@L` use must not keep a Pascal label alive.
    """
    names = set()
    for line in group:
        if line.plabel or line.is_comment:
            continue
        names.update(re.findall(r"(?<!@)\bL[0-9A-F]{4}\b", line.text))
    group[:] = [line for line in group
                if not (line.plabel and not any(
                    f"L{target:04X}" in names for target in line.defs))]


def _is_dead_asm_label(line: _Line, live: Set[int]) -> bool:
    """A pure `@L` definition line no jump in its block references.

    The definition's jump dissolved into data when the reference
    crossed the block (see _data_fallback) or every user
    converted away; the splitter keeps no other edge to it
    (dead definitions carry no refs, so _first_crossed never
    sees them). Labels are zero-width, so dropping the line
    never moves bytes.
    """
    if line.insn is not None or line.stmt or line.call_to is not None \
            or line.is_comment or line.plabel or line.cont:
        return False
    if not line.defs:
        return False
    if re.fullmatch(r"\s*@L[0-9A-Fa-f]+\s*:", line.text) is None:
        return False
    return not (set(line.defs) & live)


def _is_db_line(line: _Line) -> bool:
    """A `db ...` data line (metric-bearing, non-comment, non-code)."""
    return line.nbytes > 0 and line.insn is None and not line.stmt \
        and line.call_to is None and not line.is_comment \
        and not line.defs and not line.plabel and not line.cont \
        and re.match(r"\s*db\s", line.text) is not None


def _asm_block(lines: List[_Line], indent: str = "  ") -> List[str]:
    """Emit `lines` as asm, breaking the block around Pascal statements.

    A `call_to` line is a Pascal procedure call to another piece, a
    `stmt` line any other Pascal statement, and a `plabel` line a
    Pascal label definition: each closes the current asm statement
    and a new one opens after it, because the target lives in a
    different statement (a label reference across statements is
    Error 82, and a Pascal statement needs none). A Pascal label
    itself, however, is procedure-scoped, so a BASM jump may target
    one across statements (see _try_pascal_label). Empty input
    emits no block.
    A pure `@L` definition line whose address no jump in the
    same block references (see _is_dead_asm_label) is dropped.
    A run left with no code, data, or label lines (stray
    notes only) emits unwrapped; a run left with no lines at
    all emits nothing.
    """
    out: List[str] = []
    open_block = False
    run: List[_Line] = []

    def flush() -> None:
        nonlocal open_block
        if not run:
            return
        live = {target for line in run if line.insn is not None
                for target in (line.refs or ())}
        kept = [line for line in run
                if not _is_dead_asm_label(line, live)]
        del run[:]
        if not kept:
            return
        if not any(line.insn is not None or line.defs
                   or _is_db_line(line) for line in kept):
            out.extend(line.text for line in kept)
            return
        if not open_block:
            out.append(f"{indent}asm")
            open_block = True
        out.extend(line.text for line in kept)

    for line in lines:
        if line.call_to is not None or line.stmt or line.plabel \
                or line.cont:
            flush()
            if open_block:
                out.append(f"{indent}end;")
                open_block = False
            out.append(line.text)
        else:
            run.append(line)
    flush()
    if open_block:
        out.append(f"{indent}end;")
    return out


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
        note = i.text if not i.reloc else f"{i.text} -- segment reloc, NOT encodable in inline()"
        if i.reloc:
            lines.append(f"{indent}  {{ {note} }}")
            continue
        bs = "/".join(f"${b:02X}" for b in i.raw)
        sep = "" if i is last_real else "/"
        lines.append(f"{indent}  {bs}{sep} {{ {i.text} }}")
    if not real:
        return lines
    return [f"{indent}inline("] + lines + [f"{indent});"]


def _asm_groups(data: bytes,
                code_units: Optional[Dict[int, Tuple[str, str]]] = None,
                far_names: Optional[Dict[int, str]] = None,
                var_names: Optional[Dict[int, Tuple[str, str]]] = None,
                progress: Optional[Callable[[str], None]] = None,
                unit_entries: Optional[Dict[int, Dict[int, str]]] = None,
                sigs: Optional[Dict[int, Dict[int, "Signature"]]] = None,
                arrays: Optional[Dict[int, Tuple[str, int]]] = None,
                unit_ifaces: Optional[Dict[Tuple[int, int], Tuple]] = None,
                bridge_ifaces: Optional[
                    Dict[Tuple[int, int], Tuple]] = None,
                string_caps: Optional[Dict[int, int]] = None,
                table_layouts: Optional[Dict[int, Tuple[int, int, str,
                                                           Optional[int]]]] = None,
                pointer_layouts: Optional[Dict[int, Dict[int, Tuple[str,
                                                                     Optional[int]]]]] = None,
                record_layouts: Optional[Dict[int, Tuple[int, int, Tuple[Tuple[int, str, Optional[int]], ...]]]] = None,
                low_tables: Optional[Dict[int, Tuple[int, int]]] = None,
                low_unit: Optional[str] = None,
                rtl_safe: bool = True,
                ) -> Tuple[List[List[_Line]], List[List[_Line]],
                           Dict[int, str], bool]:
    """(pre-entry chunk groups, body groups, param headers, needs V-).

    Empty when there is no code; a single combined body group when
    everything fits into one statement part (the common case) -
    else the pre-entry becomes one group per located span, with the
    const run before each span in its group (see _span_pieces), and
    the body is split on its own. `far_names` maps System segment
    offsets to routine names for comments. `var_names` maps data
    offsets to (Pascal name, kind) for statement conversion; without
    it the body keeps the assembler spelling of every store.
    Sub-phase lines (two-space indent) go to `progress` when given.
    The fourth element tells whether a spliced span passes a
    sized actual to an open `var string` slot (see
    _SpanCtx.vrelax): the file then needs `{$V-}` to compile.

    Converted far jumps pin the split (see _BlockedByFarGoto):
    the body is rebuilt with the pinning heads left as assembler
    bytes until it splits. Each round dissolves at least one head,
    so the loop ends after at most the goto-site count (plus any
    whole-range repeat or if, which dissolve the same way).
    """
    skip: Set[int] = set()
    no_cut: FrozenSet[int] = frozenset()
    while True:
        try:
            return _asm_groups_once(data, code_units, far_names,
                                    var_names, progress, unit_entries,
                                    sigs, arrays, skip,
                                    unit_ifaces=unit_ifaces,
                                    bridge_ifaces=bridge_ifaces,
                                    no_cut=no_cut,
                                    string_caps=string_caps,
                                    table_layouts=table_layouts,
                                    pointer_layouts=pointer_layouts,
                                    record_layouts=record_layouts,
                                    low_tables=low_tables,
                                    low_unit=low_unit,
                                    rtl_safe=rtl_safe)
        except _UncutParam as uncut:
            if uncut.starts <= no_cut:
                raise RuntimeError("parameterized span cut did not "
                                   "settle") from uncut
            no_cut = no_cut | uncut.starts
        except _BlockedByFarGoto as blocked:
            fresh = set(blocked.addrs) - skip
            if not fresh:
                raise RuntimeError("statement split blocked by an "
                                   "irreducible label edge") from blocked
            skip |= fresh


def _asm_groups_once(data: bytes,
                     code_units: Optional[Dict[int, Tuple[str, str]]] = None,
                     far_names: Optional[Dict[int, str]] = None,
                     var_names: Optional[Dict[int, Tuple[str, str]]] = None,
                     progress: Optional[Callable[[str], None]] = None,
                     unit_entries: Optional[Dict[int, Dict[int, str]]] = None,
                     sigs: Optional[Dict[int, Dict[int, "Signature"]]] = None,
                     arrays: Optional[Dict[int, Tuple[str, int]]] = None,
                     goto_skip: Optional[Set[int]] = None,
                     unit_ifaces: Optional[Dict[Tuple[int, int], Tuple]] = None,
                     bridge_ifaces: Optional[
                         Dict[Tuple[int, int], Tuple]] = None,
                     no_cut: FrozenSet[int] = frozenset(),
                     string_caps: Optional[Dict[int, int]] = None,
                     table_layouts: Optional[Dict[int, Tuple[int, int, str,
                                                                Optional[int]]]] = None,
                     pointer_layouts: Optional[Dict[int, Dict[int, Tuple[str,
                                                                          Optional[int]]]]] = None,
                     record_layouts: Optional[Dict[int, Tuple[int, int, Tuple[Tuple[int, str, Optional[int]], ...]]]] = None,
                     low_tables: Optional[Dict[int, Tuple[int, int]]] = None,
                     low_unit: Optional[str] = None,
                     rtl_safe: bool = True,
                    ) -> Tuple[List[List[_Line]], List[List[_Line]],
                               Dict[int, str], bool]:
    """One _asm_groups attempt; `goto_skip` leaves heads as bytes.
    `no_cut` names recovered `ret N` span starts that stay joined to
    their neighbours (see _UncutParam).

    The third element maps spliced parameterized span starts to
    their `(params)` declaration text (see
    _splice_pre_entry_unit_spans); empty off the experimental
    bridge. The fourth tells whether a spliced span passes a
    sized actual to an open `var string` slot: the file then
    needs `{$V-}` to compile (see _SpanCtx.vrelax).
    """
    art = detect(data)
    if art.kind != "exe" or art.version not in PROFILES \
            or PROFILES[art.version].dialect != "asm":
        return [], [], {}, False
    # Silent re-analyse: reconstruct() already led the analyse
    # group, and retry attempts here must not announce it again.
    _, split, system_seg, labels, pre_entry_relocs = _analyse_uncached(data)
    if not (split.pre_entry or split.body):
        return [], [], {}, False
    # Labels are local to an asm statement (across statements TPC reports
    # Error 82), so the splitter either keeps both sides of a reference
    # together or re-enters the instruction as data.
    pre_segments = pre_gaps = pre_insns = None
    if split.pre_entry:
        pre_segments, pre_gaps, pre_insns = _pre_entry_segments(
            split.pre_entry, pre_entry_relocs)
    targets = {i.branch_target for i in split.body if i.branch_target is not None}
    if pre_insns is not None:
        targets |= {i.branch_target for insns in pre_insns.values() for i in insns
                    if i.branch_target is not None}
    if pre_segments is not None:
        for t in targets:
            if 0 <= t < len(split.pre_entry) and _label_placeable(
                    pre_segments, pre_gaps, pre_insns, t):
                labels[t] = f"@L{t:04X}"
    body_end = split.body[-1].end if split.body else None
    if body_end is not None and body_end in targets:
        labels[body_end] = f"@L{body_end:04X}"
    # Addresses the main block names directly: a string record
    # with such a reference is code-referenced (see _string_kind).
    referenced = _direct_references(split.body)
    # Pieces the compiler regenerates whole: their string records are
    # hoisted literals of native WriteLn and string-assignment
    # statements, so they become plain procedures (see _plain_spans).
    # Empty when no call site is recognised or the variable model has
    # no Text or string variable.
    writeln_sites: Dict[int, Tuple[int, int, int]] = {}
    assign_sites: Dict[int, Tuple[int, int, int, int]] = {}
    mixed_sites: Dict[int, Tuple[int, int, int, int, int, int]] = {}
    cond_sites: Dict[int, Tuple[int, int, int, int, str]] = {}
    readln_sites: Dict[int, Tuple[int, int, int, int]] = {}
    readstr_sites: Dict[int, Tuple[int, int, int, int]] = {}
    readstr_sites: Dict[int, Tuple[int, int, int, int]] = {}
    bareread_sites: Dict[int, Tuple[int, int]] = {}
    trivial_pre_sites: Dict[int, Tuple[str, str, int]] = {}
    file_sites: Dict[int, Tuple[str, int, int, int]] = {}
    file_hoisted: Set[int] = set()
    chunk_writes: Dict[int, Tuple[int, int, int]] = {}
    write_hoisted: Set[int] = set()
    cond_hoisted: Set[int] = set()
    helpers: Dict[int, HelperShape] = {}
    literals: Dict[int, bytes] = {}
    record_text: Dict[int, bytes] = {}
    text_names: Dict[int, str] = {}
    string_names: Dict[int, str] = {}
    int_names: Dict[int, str] = {}
    plain_spans: Set[int] = set()
    hoisted: Set[int] = set()
    # Regenerated epilogues (see _rewrite_exits). Filled by the
    # pre-entry pass below; pieces without one rewrite nothing.
    exits: Dict[int, Tuple[int, int]] = {}
    pre_items: List[_Line] = []
    if split.pre_entry and system_seg is not None:
        from .mz import parse_mz
        image = parse_mz(data)
        bounds = dict(image.relocation_segment_ranges())
        if system_seg in bounds:
            helpers = shape_offsets(
                image.image[system_seg * 16:bounds[system_seg] * 16])
            writeln_sites, literals = _writeln_sites(
                split.pre_entry, pre_entry_relocs, helpers)
            assign_sites, assign_literals = _strassign_sites(
                split.pre_entry, pre_entry_relocs, helpers)
            mixed_sites, mixed_literals = _writemix_sites(
                split.pre_entry, pre_entry_relocs, helpers)
            stmt_write_sites, stmt_write_literals = _write_stmt_sites(
                split.pre_entry, pre_entry_relocs, helpers)
            cond_sites, cond_literals = _cond_sites(
                split.pre_entry, pre_entry_relocs, helpers)
            readln_sites = _readln_sites(
                split.pre_entry, pre_entry_relocs, helpers)
            readstr_sites = _readstr_sites(
                split.pre_entry, pre_entry_relocs, helpers)
            bareread_sites = _bareread_sites(
                split.pre_entry, pre_entry_relocs, helpers)
            file_sites, file_literals = _file_sites(
                split.pre_entry, pre_entry_relocs, helpers)
            literals = {**literals, **assign_literals, **mixed_literals,
                        **cond_literals, **file_literals}
            pre_strings, _, _ = _pre_entry_segments(
                split.pre_entry, pre_entry_relocs)
            record_text = {s: bytes(t) for kind, s, _, t in pre_strings
                           if kind == "string"}
            text_names = {off: name for off, (name, kind) in (var_names or {}).items()
                          if kind == "text"}
            string_names = {off: name for off, (name, kind) in (var_names or {}).items()
                            if kind == "string"}
            int_names = {off: name for off, (name, kind) in (var_names or {}).items()
                         if kind == "integer"}
            long_names = {off: name for off, (name, kind) in (var_names or {}).items()
                          if kind == "longint"}
            word_names = {off: (name, kind)
                          for off, (name, kind) in (var_names or {}).items()
                          if kind in ("word", "integer")}
            # The main-only plain rows are off by default: the
            # unit route renders every candidate span and the
            # chunk families keep the rest, so plain spans convert
            # nowhere and hoist nothing. TPDECOMP_MAIN_PLAIN_SPANS=1
            # restores them, for measuring the two against each
            # other.
            if os.environ.get("TPDECOMP_MAIN_PLAIN_SPANS") == "1":
                plain_spans, hoisted = _plain_spans(
                    split.pre_entry, pre_entry_relocs, writeln_sites,
                    literals, text_names, assign_sites, string_names,
                    mixed_sites, int_names, cond_sites,
                    g_plus=split.g_plus)
            else:
                plain_spans, hoisted = set(), set()
            # File statements convert wherever their guards hold
            # (plain pieces keep their five families): the file must
            # name a Text variable, an Assign name a known record,
            # no jump may land inside the shape, and the shape must
            # sit within one procedure span (pieces cut at span
            # ends). Qualified names join the hoisted set so no db
            # copy doubles the TPC-hoisted literal.
            targets = {i.branch_target
                       for insns in pre_insns.values() for i in insns
                       if i.branch_target is not None}
            targets |= {i.branch_target for i in split.body
                        if i.branch_target is not None}
            spans = _procedure_spans(split.pre_entry)
            file_sites = _qualify_file_sites(file_sites, text_names,
                                             literals, targets, spans)
            for addr, (kind, _, arg, _) in file_sites.items():
                if kind == "assign":
                    file_hoisted.add(arg)
            # 1-arg WriteLn converts in any piece (plain pieces own
            # their spans' sites through the plain path below, so
            # only chunk sites land here); each hoists its own
            # literal and drops its db record like an Assign name.
            plain_ranges = [s for s in spans if s[0] in plain_spans]
            # Long-sub-Random stores convert in plain pieces
            # through the shared long_sub_random_assign shape
            # (item 4, probe MONFREE): the first plain numeric
            # family, so only plain sites land here, mirroring
            # the chunk filters below. No literals ride along,
            # so nothing hoists.
            plain_lsubrands = _qualify_plain_lsubrand_sites(
                _lsubrand_sites(split.pre_entry, pre_entry_relocs,
                                helpers),
                var_names or {}, targets, spans, plain_spans)
            # Constant inits, zero stores, copies and LongInt
            # arithmetic in chunks (item 4, probe EXPR/EXPR2):
            # the expression family renders through the shared
            # shapes; the arith/const/zero/copy arms retired with
            # the unit-renderer convergence (identical output on
            # both artifacts with them zeroed). Plain pieces keep
            # their arms.
            chunk_shapes: Dict[int, Tuple[Tuple[str, ...], int, tuple]] = {}
            for table in (
                    _qualify_chunk_expr_sites(
                        _expr_sites(split.pre_entry, pre_entry_relocs),
                        var_names or {}, targets, spans, plain_spans),
            ):
                for addr, hit in table.items():
                    chunk_shapes.setdefault(addr, hit)
            # Early-exit spellings: the regenerated epilogues are the
            # plain pieces' `pop bp; ret` (see _mark_plain; `leave;
            # ret` under {$G+}) and the main block's peeled glue, so
            # exit-targeted jumps read `Exit` (see _rewrite_exits).
            body_exit = split.epilogue[0].addr if split.epilogue else None
            exits = {end - 2: (start, end) for start, end in spans
                     if split.pre_entry[end - 2:end]
                     in (b"\x5D\xC3", b"\xC9\xC3")}
            if body_exit is not None:
                exits[body_exit] = (0, len(split.pre_entry))
            chunk_writes = {
                addr: site for addr, site in _qualify_writeln_sites(
                    writeln_sites, text_names, literals,
                    targets, spans).items()
                if not any(s0 <= addr < s1
                           for s0, s1 in plain_ranges)}
            write_hoisted = {literal for _, literal, _
                             in chunk_writes.values()}
            # Multi-group Write/WriteLn converts in chunks too, through
            # the shared write_stmt grammar (item 4: explicit widths
            # and sub/mul/shl values). Plain pieces keep their own
            # families, so only chunk sites land here, like above.
            # Hoisting drops only fully-owned literals (see
            # _owned_chunk_literals): 0397h names eleven raw long*
            # sites besides two converting subs, so it stays listed.
            chunk_write_stmts = {
                addr: site for addr, site in _qualify_chunk_write_stmts(
                    stmt_write_sites, text_names,
                    {**literals, **stmt_write_literals}, var_names or {},
                    targets, spans).items()
                if not any(s0 <= addr < s1
                           for s0, s1 in plain_ranges)}
            for lit in _owned_chunk_literals(
                    chunk_write_stmts, pre_insns, hoisted, write_hoisted):
                write_hoisted.add(lit)
            # Chunk string assignment converts through the shared
            # str_const_assign shape (item 4, probes ASGSTR/MIXU;
            # the same bytes the plain path reads as `S := 'lit'`
            # - one shared reading everywhere). Its source record
            # hoists on ownership exactly like chunk-write
            # literals.
            chunk_assigns = {
                addr: site for addr, site in _qualify_chunk_assign_sites(
                    assign_sites, literals,
                    string_names, targets, spans).items()
                if not any(s0 <= addr < s1
                           for s0, s1 in plain_ranges)}
            for lit in _owned_chunk_literals(
                    chunk_assigns, pre_insns, hoisted, write_hoisted):
                write_hoisted.add(lit)
            # Chunk numeric-compare ifs convert through the shared
            # num_cond shape (item 4). Plain pieces share this
            # family: numeric conditions own no string records,
            # so none of the hoisting rules that keep the other
            # families apart apply. Straight-line bodies are
            # verified at emission; bodies with jumps stay raw
            # (no numeric goto-form in chunks).
            cond_jumps = _cond_jump_targets(split.pre_entry,
                                             pre_entry_relocs)
            chunk_num_conds = _qualify_chunk_num_conds(
                _num_cond_sites(split.pre_entry, pre_entry_relocs,
                                helpers),
                var_names or {}, targets, spans,
                cond_jumps)
            # Chunk string-compare goto-ifs convert through the
            # shared str_eq_cmp shape (item 4); plain pieces keep
            # their structured-if path, so only chunk sites land
            # here. Fully-owned literals hoist through the same
            # ownership rule as chunk writes (see
            # _owned_cond_literals): the statement names the
            # record, so TPC pools it and a db copy would double
            # it in place.
            chunk_conds = {
                addr: site for addr, site in _qualify_chunk_cond_sites(
                    cond_sites, string_names, literals,
                    targets, spans).items()
                if not any(s0 <= addr < s1
                           for s0, s1 in plain_ranges)}
            cond_hoisted = _owned_cond_literals(
                chunk_conds, cond_sites, pre_insns,
                hoisted | write_hoisted)
            # An or-of-ands with string guards takes over its rungs
            # the same way: every string rung must already have
            # qualified as a single compare (literal ownership).
            # The chunk or_ands arm retired with the unit-renderer
            # convergence (identical output on both artifacts with
            # it zeroed).
            # String `or` chains take over their rungs' single
            # compares only when every rung already qualified as one
            # (so the literal hoisting above stays exact). The
            # chunk or/repeat arms retired with the unit-renderer
            # convergence (identical output on both artifacts
            # with them zeroed); rung gating stays on chunk_conds.
            jumps: Dict[int, Set[int]] = {}
            for group in pre_insns.values():
                for insn in group:
                    if insn.branch_target is not None \
                            and insn.mnemonic != "call":
                        jumps.setdefault(insn.branch_target,
                                         set()).add(insn.addr)
            # Trivial far calls convert in pre-entry pieces too
            # (the plain families never included one): bare and
            # single-argument calls to signature-backed unit
            # entries (`TextColor(6);`, `Delay(500);`) through
            # the shared shape-plus-signature rule. The shared
            # span/jump qualifier keeps every shape inside one
            # span with no labelable middle, like all families.
            trivial_pre_sites = _qualify_shape_sites(
                _trivial_pre_sites(split.pre_entry, pre_entry_relocs,
                                   unit_entries, sigs, word_names,
                                   custom=True,
                                   ifaces=bridge_ifaces or unit_ifaces),
                targets, spans)
    # Body Write/WriteLn sites (item 4): the main block
    # lowers the same shapes the pre-entry pieces convert
    # (see _body_write_sites). Computed before any listing
    # is built so the records only these sites name drop
    # from the pre-entry db copies (drop+hoist: TPC pools
    # them at the part head, replacing the dropped bytes
    # one-for-one, so every downstream offset holds).
    body_write_sites, body_write_drops = _body_write_sites(
        split, helpers, var_names or {}, record_text)
    # The body is built before the pre-entry listings so converted
    # body string compares can contribute their records to the same
    # drop set (see _body_items): the pre-entry const runs must not
    # re-emit a record the main block pools itself.
    body_cond_drops: Set[int] = set()
    body_items = _body_items(split, labels, system_seg, code_units,
                             far_names, var_names=var_names,
                             unit_entries=unit_entries, helpers=helpers,
                             literals=record_text, hoisted=hoisted,
                             sigs=sigs,
                             unit_ifaces=bridge_ifaces or unit_ifaces,
                             goto_skip=goto_skip,
                             writes=body_write_sites,
                             pre_insns=pre_insns,
                             cond_drops=body_cond_drops,
                             string_caps=string_caps,
                             record_layouts=record_layouts)
    if split.pre_entry:
        pre_items = _pre_entry_items(
            split.pre_entry, code_offsets=pre_entry_relocs,
            labels=labels, referenced=referenced,
            code_units=code_units, system_seg=system_seg,
            far_names=far_names, writeln=writeln_sites, literals=literals,
            text_names=text_names,
            hoisted=hoisted | file_hoisted | write_hoisted
            | cond_hoisted | body_write_drops | body_cond_drops,
            plain=plain_spans,
            unit_entries=unit_entries, assign=assign_sites,
            string_names=string_names, mixed=mixed_sites,
            int_names=int_names, conds=cond_sites,
            word_names=word_names, readln=readln_sites,
            bareread=bareread_sites,
            files=file_sites,
            byte_names={o: n for o, (n, k) in (var_names or {}).items()
                        if k in ("byte", "shortint")},
            long_names=long_names,
            arrays=arrays,
            trivial=trivial_pre_sites,
            chunk_writes=chunk_writes, chunk_stmts=chunk_write_stmts,
            chunk_conds=chunk_conds,
            chunk_nums=chunk_num_conds,
            chunk_assigns=chunk_assigns,
            plain_lsubrands=plain_lsubrands,
            chunk_shapes=chunk_shapes,
            exits=exits)
    pre_items = _unshape_asm_only_span_stmts(
        pre_items, split.pre_entry, labels, system_seg, far_names,
        plain_spans, code_units, unit_entries)
    if progress is not None:
        progress(f"  groups: {len(pre_items)} pre-entry items, "
                 f"{len(body_items)} body")
    try:
        groups = _split_statements(pre_items + body_items, progress,
                                   _BLOCK_EXTRA)
    except _BlockedByFarGoto:
        # The probe split is throwaway for span-bearing inputs
        # (the piece path below rebuilds pre_items and the body
        # fresh): pinned cuts here must not dissolve gotos the
        # real per-group splits carry inside single parts. Inputs
        # without spans keep the raise: their multi-part verdict
        # needs the skip loop.
        if not (split.pre_entry
                and _procedure_spans(split.pre_entry)):
            raise
        groups = [[], []]
    if len(groups) <= 1 and not (split.pre_entry
                                  and _procedure_spans(split.pre_entry)):
        return [], groups, {}, False
    # A pre-entry holding located procedures takes the piece path
    # even when the combined block would fit one statement part:
    # TPC lays procedure bodies before the main block, so only
    # piece procedures land pre-entry bytes at their original
    # offsets - a main-block blob shifts them all by the
    # regenerated startup glue and every baked cs offset with
    # them. Const-only pre-entries keep the combined form.
    # Multi-part output: rebuild fresh (the probe split above may
    # have re-emitted crossing references as data) and split the
    # pre-entry into span procedures plus body groups.
    pre_fresh = _pre_entry_items(
        split.pre_entry, code_offsets=pre_entry_relocs,
        labels=labels, referenced=referenced,
        code_units=code_units, system_seg=system_seg,
        far_names=far_names, writeln=writeln_sites, literals=literals,
        text_names=text_names,
        hoisted=hoisted | file_hoisted | write_hoisted
        | cond_hoisted | body_write_drops | body_cond_drops,
        plain=plain_spans, unit_entries=unit_entries,
        assign=assign_sites, string_names=string_names,
        mixed=mixed_sites, int_names=int_names,
        conds=cond_sites, word_names=word_names,
        readln=readln_sites, bareread=bareread_sites, files=file_sites,
        byte_names={o: n for o, (n, k) in (var_names or {}).items()
                    if k in ("byte", "shortint")},
        long_names=long_names, arrays=arrays,
        chunk_writes=chunk_writes,
        trivial=trivial_pre_sites,
        chunk_stmts=chunk_write_stmts,
        chunk_conds=chunk_conds,
        chunk_nums=chunk_num_conds,
        chunk_assigns=chunk_assigns,
        plain_lsubrands=plain_lsubrands,
        chunk_shapes=chunk_shapes,
        exits=exits) \
        if split.pre_entry else []
    pre_fresh = _unshape_asm_only_span_stmts(
        pre_fresh, split.pre_entry, labels, system_seg, far_names,
        plain_spans, code_units, unit_entries) if split.pre_entry else []
    pre_param_ends: FrozenSet[int] = frozenset()
    pre_recovered: Dict[int, Tuple[Tuple[ParamSlot, ...], int]] = {}
    pre_headers: Dict[int, Tuple[str, Optional[str]]] = {}
    pre_bases: Dict[int, int] = {}
    # The main program's procedures render through the unit renderer
    # (scan_pre_entry_spans, _splice_pre_entry_unit_spans) wherever it
    # does no worse than the main-only rows (_splice_cost).
    # TPDECOMP_MAIN_PROCS_AS_UNITS=0 keeps the main-only rows alone,
    # for measuring the two against each other.
    gated = bool(split.pre_entry
                 and os.environ.get("TPDECOMP_MAIN_PROCS_AS_UNITS",
                                    "1") != "0")
    located: List[Tuple[int, int]] = []
    if split.pre_entry:
        for start, end in _procedure_spans(split.pre_entry):
            if not located or start >= located[-1][1]:
                located.append((start, end))
    string_var = next((name for _, name in sorted(string_names.items())),
                      None)
    cut_starts: FrozenSet[int] = frozenset()
    if split.pre_entry:
        # Recovered parameterized spans cut their own pieces (see
        # _span_pieces): the recovery runs before piece cutting so
        # each `ret N` span owns its const run and span exactly. The
        # gated unit route cuts every recovered span and takes its
        # headers from the splice; the default route cuts the spans
        # _param_cut_ends accepts and declares the headers itself.
        pre_recovered = recover_pre_entry_params(
            split.pre_entry, pre_entry_relocs, helpers,
            var_names or {}, split.body)
        refs_all = {t for line in pre_fresh for t in line.refs}
        pre_param_ends = _param_cut_ends(
            split.pre_entry, located, pre_recovered, refs_all,
            string_var, no_cut)
        cut_starts = frozenset(start for start, end in located
                               if end in pre_param_ends)
    pre_groups = _span_pieces(
        split.pre_entry, pre_entry_relocs, pre_fresh,
        param_ends=pre_param_ends)
    # Entries map before _mark_plain drops plain frames: the frame lines
    # still present name each span start, while after the drop the first
    # spanned line sits past it and body calls to span entries would
    # miss, gain `begin` calls, and move every later segment.
    entries, starts = _piece_entries(pre_groups)
    _mark_plain(split.pre_entry, pre_groups, plain_spans)
    pre_spliced: Dict[int, int] = {}
    needs_vrelax = False
    if gated:
        # Experimental pseudo-unit route (the pre-entry scan API pins
        # the scan; gated by env var until the trial-link verdict).
        from .unit_reconstruct import scan_pre_entry_spans
        scan = scan_pre_entry_spans(
            split.pre_entry, pre_entry_relocs, helpers,
            var_names or {}, arrays or {}, system_seg,
            split.body, code_units=code_units,
            unit_entries=unit_entries, sigs=sigs,
            protected_literals=referenced, recovered=pre_recovered,
            ifaces=bridge_ifaces or unit_ifaces,
            string_caps=string_caps, table_layouts=table_layouts,
            pointer_layouts=pointer_layouts,
            record_layouts=record_layouts,
            low_tables=low_tables, low_unit=low_unit,
            rtl_safe=rtl_safe)
        # The default route cuts and declares the ret-N spans
        # _param_cut_ends accepts; the splice takes one of those
        # only whole-shell (its own header and frame), never inside
        # the raw wrapper, where a value-string copy the renderer
        # names as its parameter would read the caller's pointer.
        applied, pre_headers, pre_bases = _splice_pre_entry_unit_spans(
            split.pre_entry, pre_groups, entries,
            [span for span in scan.spans
             if span.start not in cut_starts or span.shell is not None],
            cut_starts, starts)
        pre_spliced = {start: entries[start] for start in applied
                       if start in entries}
        needs_vrelax = any(span.needs_vrelax for span in scan.spans
                           if span.start in applied)
        # A spliced piece's literal run pools ahead of its code (the
        # unit statements name it), so the procedure enters on the
        # span itself: calls fold their offset from there.
        for start, index in pre_spliced.items():
            starts[index] = start
        if applied:
            _mark_plain(split.pre_entry, pre_groups, plain_spans)
        if progress is not None:
            progress(f"  groups: pre-entry unit {len(applied)} of "
                     f"{len(scan.entries)} hinted spans "
                     f"({len(scan.spans)} converted)")
    # Each cut span must have landed alone in its piece (a size split
    # or a fused tail leaves its header without one procedure to
    # sit on): name the offenders and let the caller cut again.
    headered: Dict[int, Tuple[int, int]] = {}
    uncut: Set[int] = set()
    piece_at = _piece_by_insn(pre_groups)
    for start, end in located:
        if start not in cut_starts or start in pre_spliced:
            # A spliced span carries the splice's own header and
            # frame handling (see _splice_pre_entry_unit_spans).
            continue
        index = piece_at.get(start)
        group = pre_groups[index] if index is not None else []
        tops = [line.span[1] for line in group if line.span is not None]
        if not group or group[0].plain or not tops \
                or max(tops) != end - 3:
            uncut.add(start)
            continue
        headered[index] = (start, end)
    if uncut:
        raise _UncutParam(uncut)
    pooled = _pool_leading_records(
        split.pre_entry, pre_entry_relocs, pre_groups, entries,
        string_var, cut_starts) if split.pre_entry else set()
    if pooled:
        # Only the pooled pieces re-map: the rest keep the entries
        # taken before _mark_plain dropped their plain frames (a
        # fresh map would put a plain piece's start past its frame,
        # and calls to it would fall back to data).
        fresh_entries, fresh_starts = _piece_entries(pre_groups)
        entries = {addr: index for addr, index in entries.items()
                   if index not in pooled}
        entries.update((addr, index) for addr, index
                       in fresh_entries.items() if index in pooled)
        starts = {index: (fresh_starts[index] if index in pooled
                          else start)
                  for index, start in starts.items()
                  if index not in pooled or index in fresh_starts}
    for index, (start, end) in headered.items():
        lows = [line.span[0] for line in pre_groups[index]
                if line.span is not None]
        if min(lows) != start:
            uncut.add(start)
        else:
            pre_headers[start] = (param_decl_text(
                pre_recovered[start][0], True), None)
    if uncut:
        raise _UncutParam(uncut)
    # The body is built after the pieces so its calls to a piece's
    # entry can become real calls with the piece's const-run offset
    # (see _piece_entries).
    body_fresh = _body_items(split, labels, system_seg, code_units,
                             far_names, entries, starts, var_names,
                             unit_entries, helpers=helpers,
                             literals=record_text, hoisted=hoisted,
                             sigs=sigs,
                             unit_ifaces=bridge_ifaces or unit_ifaces,
                             goto_skip=goto_skip,
                             writes=body_write_sites,
                             headered=frozenset(headered)
                             | frozenset(index for start, index
                                         in pre_spliced.items()
                                         if start in pre_headers),
                             string_caps=string_caps,
                             record_layouts=record_layouts)
    _convert_cross_chunk(pre_groups + [body_fresh], pre_bases, starts,
                         pre_spliced)
    trailing = None
    if split.pre_entry and len(pre_groups) - 1 not in headered:
        trailing = _pool_trailing_records(
            split.pre_entry, pre_groups, string_var)
    if progress is not None:
        progress(f"  groups: {len(pre_groups)} span pieces, "
                 f"{len(body_fresh)} body lines")
    body_groups = [g for g in _split_statements(
        (trailing or []) + body_fresh, progress, _BLOCK_EXTRA,
        _BODY_TARGET) if g]
    if trailing is not None:
        if len(body_groups) == 1:
            del pre_groups[-1]
        else:
            # A split main block pools each part's literals ahead of
            # that part's own frame: keep the record piece instead.
            body_groups = [g for g in _split_statements(
                body_fresh, progress, _BLOCK_EXTRA, _BODY_TARGET) if g]
    pre_final = []
    for gindex, group in enumerate(pre_groups):
        parts = [g for g in _split_statements(group, progress) if g]
        if gindex in headered and len(parts) != 1:
            raise _UncutParam({headered[gindex][0]})
        for part in parts:
            _fuse_for_loops(part)
            _goto_trivial_jumps(part)
            # A converted goto joins its header line the way the
            # earlier emission passes left it (the merge the
            # fusions apply to native goto statements).
            _elide_begin_end(part)
            _fuse_and_ifs(part, set())
            _fuse_then_begin(part)
            _rewrite_exits(part, exits)
            _dissolve_twins(part)
            _drop_dead_plabels(part)
            if gindex in headered and not _drop_param_frame(
                    part, *headered[gindex], data=split.pre_entry):
                raise _UncutParam({headered[gindex][0]})
        pre_final.extend(parts)
    for part in body_groups:
        _fuse_for_loops(part)
        _goto_trivial_jumps(part)
        _elide_begin_end(part)
        _fuse_and_ifs(part, set())
        _fuse_then_begin(part)
        _rewrite_exits(part, exits)
        _drop_dead_plabels(part)
    return pre_final, body_groups, pre_headers, needs_vrelax
_FOR_INIT_RE = re.compile(r"^\s*([A-Za-z_][\w.]*) := (-?\d+);$")
_FOR_TEST_RE = re.compile(
    r"^\s*if ([A-Za-z_][\w.]*) <> (-?\d+) then goto (L[0-9A-F]{4});$")
_FOR_VAR_ADDR_RE = re.compile(r"(?:^|\.)[A-Za-z]([0-9A-F]{4})$")
_FOR_STR_RE = re.compile(r"'(?:[^']|'')*'")
_FOR_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z_0-9]*\b")
# inc/dec of a global (opcode pair -> direction); FF is the word and FE
# the byte form, ModRM 06 increments and 0E decrements.
_FOR_STEP_OPS = {b"\xFF\x06": "to", b"\xFF\x0E": "downto",
                 b"\xFE\x06": "to", b"\xFE\x0E": "downto"}


def _structure_delta(text: str) -> int:
    """Net block depth a Pascal statement line opens (strings ignored)."""
    words = [w.lower() for w in _FOR_IDENT_RE.findall(
        _FOR_STR_RE.sub("''", text))]
    opens = sum(1 for w in words if w in ("begin", "repeat", "case", "asm"))
    closes = sum(1 for w in words if w in ("end", "until"))
    return opens - closes


def _label_only(line: _Line) -> bool:
    return line.insn is None and not line.stmt and line.call_to is None \
        and not line.is_comment and bool(line.defs)


def _fuse_for_loops(group: List[_Line]) -> None:
    """Spell TPC's counted-loop lowering as a `for` statement, in place.

    `for V := A to B do S` over a global counter compiles to
    `V := A ; jmp T ; L: inc V ; T: S ; cmp V, B ; jne L` (`dec` for
    `downto`; probes/py/forword_probe.py, probes/py/forglobal_probe.py:
    the same shape for Word and Byte counters, in the main block and in
    a procedure). The goto spelling of the same loop is not
    byte-equal: its conditional goto lowers to `je over ; jmp L`, two
    bytes longer. The bytes decide the match - the two-byte jump over
    exactly one four-byte inc/dec of the counter's own address - and the
    statement lines supply the bounds. Only a loop whose labels nothing
    else references fuses, so no jump into or out of the body loses its
    target; the labels and the three control lines go, and the `for`
    header and its closing `end;` take over the covered bytes.
    """
    if not group or group[0].plain:
        return
    if not any(line.stmt for line in group):
        return
    n = len(group)
    i = 0
    while i < n:
        init = group[i]
        m = _FOR_INIT_RE.match(init.text) \
            if init.stmt and init.insn is None else None
        if m is None or init.span is None or i + 1 >= n:
            i += 1
            continue
        jline = group[i + 1]
        jmp = jline.insn
        if jmp is None or jline.stmt or jmp.mnemonic != "jmp" \
                or jmp.reloc or jmp.raw != b"\xEB\x04":
            i += 1
            continue
        name, start_val = m.group(1), int(m.group(2))
        lb, target = jmp.end, jmp.end + 4
        j = i + 2
        dropped = [i + 1]
        while j < n and _label_only(group[j]) \
                and set(group[j].defs) <= {lb}:
            dropped.append(j)
            j += 1
        if j >= n:
            i += 1
            continue
        inc = group[j]
        step = inc.insn
        direction = _FOR_STEP_OPS.get(step.raw[:2]) \
            if step is not None and not inc.stmt and not step.reloc \
            and step.addr == lb and len(step.raw) == 4 else None
        am = _FOR_VAR_ADDR_RE.search(name)
        if direction is None or am is None \
                or int(am.group(1), 16) != int.from_bytes(
                    step.raw[2:4], "little"):
            i += 1
            continue
        dropped.append(j)
        j += 1
        while j < n and _label_only(group[j]) \
                and set(group[j].defs) <= {target}:
            dropped.append(j)
            j += 1
        body_start = j
        depth = 0
        end = None
        for k in range(body_start, n):
            line = group[k]
            if not (line.stmt and line.insn is None):
                continue
            tm = _FOR_TEST_RE.match(line.text)
            if depth == 0 and tm is not None and tm.group(1) == name \
                    and tm.group(3) == f"L{lb:04X}":
                end = k
                break
            depth += _structure_delta(line.text)
            if depth < 0:
                break
        if end is None or end == body_start:
            i += 1
            continue
        bound = int(_FOR_TEST_RE.match(group[end].text).group(2))
        if (direction == "to" and not start_val < bound) \
                or (direction == "downto" and not start_val > bound):
            i += 1
            continue
        dropped.append(end)
        gone = set(dropped)
        if any(k not in gone and (lb in (line.refs or ())
                                  or target in (line.refs or ()))
               for k, line in enumerate(group)):
            i += 1
            continue
        indent = init.text[:len(init.text) - len(init.text.lstrip())]
        header = _Line(
            f"{indent}for {name} := {start_val} {direction} {bound} "
            f"do begin",
            nbytes=init.nbytes + jmp.end - jmp.addr + len(step.raw),
            span=(init.span[0], inc.span[1]) if inc.span else None,
            stmt=True)
        footer = _Line(f"{indent}end;", nbytes=group[end].nbytes,
                       span=group[end].span, stmt=True)
        first = group[body_start]
        if target in first.defs:
            first.defs = tuple(d for d in first.defs if d != target)
        group[i:end + 1] = [header] + group[body_start:end] + [footer]
        n = len(group)
        i += 1


def _piece_by_insn(groups: List[List[_Line]]) -> Dict[int, int]:
    """Map each instruction address a piece holds to the piece's index."""
    found: Dict[int, int] = {}
    for index, group in enumerate(groups):
        for line in group:
            if line.insn is not None:
                found.setdefault(line.insn.addr, index)
    return found


class _UncutParam(Exception):
    """A parameterized span could not stay in a piece of its own.

    Raised when the piece cut for a recovered `ret N` span turned
    out split (by size) or fused away from its tail, so its header
    could not land on one procedure; the caller re-runs with the
    named span starts left joined to their neighbours.
    """

    def __init__(self, starts: Iterable[int]) -> None:
        self.starts = frozenset(starts)
        super().__init__("parameterized span not cuttable: %r"
                         % (sorted(self.starts),))


def _tile_records(data: bytes, lo: int, hi: int
                  ) -> Optional[List[Tuple[int, bytes]]]:
    """(offset, text) of the length-prefixed records tiling [lo, hi), else None.

    An empty record (`db 0`) is the pooled `''` literal (probe E2 in
    probes/py/emptystr_probe.py).
    """
    out: List[Tuple[int, bytes]] = []
    pos = lo
    while pos < hi:
        count = data[pos]
        if pos + 1 + count > hi:
            return None
        out.append((pos, bytes(data[pos + 1:pos + 1 + count])))
        pos += 1 + count
    return out


def _pool_statement(text: bytes, string_var: Optional[str]) -> Optional[str]:
    """The dead statement that makes TPC pool one record, else None.

    A literal of two or more characters, or the empty one, pools
    through `Write`; a one-character literal is a Char there and
    pools nothing, so it goes through a string variable instead
    (probes/py/onechar_probe.py). The empty one cannot: `S := ''`
    only zeroes the length byte (probes/py/deadempty_probe.py).
    Over-long lines are refused (TPC's 127 column limit).
    """
    lines = _pool_statement_lines(text, string_var)
    if lines is None or len(lines) != 1:
        return None
    return lines[0]


def _pool_statement_lines(text: bytes,
                          string_var: Optional[str]) -> Optional[List[str]]:
    """Dead statements pooling one record, wrapped past the cap.

    Same single line as _pool_statement while it fits; longer
    literals wrap across lines with `+`-joined element groups
    (probe W1 in probes/py/wraplit_probe.py: TPC folds the
    concatenation to one constant and pools one record -
    juxtaposed elements alone do not span lines, Error 89).
    A single element past the cap stays unspellable.
    """
    literal = _pas_string_literal(text)
    if len(text) == 1:
        if string_var is None:
            return None
        line = f"  if False then {string_var} := {literal};"
        return [line] if len(line) <= 120 else None
    line = f"  if False then Write({literal});"
    if len(line) <= 120:
        return [line]
    opener, closer, indent = "  if False then Write(", ");", "    "
    parts = _pas_string_parts(text)
    lines: List[str] = []
    current = opener
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        end = closer if last else " +"
        if len(current) + len(part) + len(end) <= 120:
            current += part
            continue
        lines.append(current if current == opener else current + " +")
        current = indent + part
        if len(current) + len(end) > 120:
            return None
    lines.append(current + closer)
    return lines


def _record_gap(data: bytes, lo: int, hi: int,
                string_var: Optional[str]) -> Optional[List[Tuple[int, bytes]]]:
    """The records a piece pools ahead of its frame, when they can pool.

    The bytes [lo, hi) must tile into distinct records (TPC pools one
    copy of a literal), each expressible as a dead statement.
    """
    records = _tile_records(data, lo, hi)
    if not records or len({text for _, text in records}) != len(records):
        return None
    if any(_pool_statement(text, string_var) is None
           for _, text in records):
        return None
    return records


def _param_cut_ends(data: bytes, located: List[Tuple[int, int]],
                    recovered: Dict[int, Tuple[Tuple[ParamSlot, ...], int]],
                    refs: Set[int], string_var: Optional[str],
                    no_cut: FrozenSet[int] = frozenset()
                    ) -> FrozenSet[int]:
    """Span ends of recovered `ret N` spans that can own a piece.

    A cut span's header makes TPC emit the frame `55 89 E5` and the
    callee-cleaned tail (`5D`/`C9` + `C2 N 00`) itself, so the span must be
    alone in its piece (the previous span ended in a cut, mirroring
    _span_pieces), no jump or label may name the bytes that vanish
    into TPC's frame (a jump to the `pop bp` is fine: TPC's own tail
    opens on the same `5D`, and the dropped raw one leaves the label
    on it), and the bytes ahead of its head must be
    empty or pool through dead statements: an `assembler;` or
    `begin` procedure puts its own frame first. An `enter` head
    never cuts: its allocation is fused into the dropped head
    byte, so no header alone regenerates it at this layer (the
    shell splice, which declares the locals, owns those).
    """
    cuts: Set[int] = set()
    previous = 0
    last_end = 0
    for start, end in located:
        eligible = (
            previous == last_end and start in recovered
            and start not in no_cut and end < len(data)
            and data[start:start + 3] == b"\x55\x89\xE5"
            and data[end - 4:end - 3] in (b"\x5D", b"\xC9")
            and data[end - 3:end - 2] == b"\xC2"
            and bool(param_decl_text(recovered[start][0], True))
            and not any(b in refs for b in (
                start + 1, start + 2, end - 3, end - 2, end - 1)))
        if eligible and previous < start:
            eligible = _record_gap(data, previous, start,
                                   string_var) is not None
        if eligible:
            cuts.add(end)
            previous = end
        elif end < len(data) and data[end - 1] == 0xC3 \
                and (end - 1) not in refs:
            previous = end
        last_end = end
    return frozenset(cuts)


def _pool_leading_records(data: bytes, relocs: Set[int],
                          groups: List[List[_Line]],
                          entries: Dict[int, int],
                          string_var: Optional[str] = None,
                          cut_starts: FrozenSet[int] = frozenset()
                          ) -> Set[int]:
    """Pool a piece's leading record run through dead statements.

    TPC pools only the string literals a procedure's statements name,
    ahead of its own frame, in order of first use, so a record run
    that sits in the body as `db` lands behind that frame. A literal
    inside a branch TPC folds away still pools, in source order, and
    generates no code; later live uses reuse the pooled copy, and the
    procedure symbol sits on the frame after the pool
    (probes/py/poolorder_probe.py, probes/py/deadlit_probe.py). A
    piece that renders in `begin` mode (or owns a header, see
    _param_cut_ends) and whose gap before its frame tiles into
    distinct records gets a dead statement per record, in run order,
    and its `db` lines go (a record a live statement names has no
    `db` line left; its dead statement just pools it first). Anything
    the lines do not account for exactly is left alone. Returns the
    indexes of the pieces that changed (the caller refreshes their
    entries).
    """
    changed: Set[int] = set()
    previous = 0
    located: List[Tuple[int, int]] = []
    for start, end in _procedure_spans(data):
        if not located or start >= located[-1][1]:
            located.append((start, end))
    piece_at = _piece_by_insn(groups)
    for start, end in located:
        gap_lo, previous = previous, end
        if gap_lo >= start or data[start:start + 3] != b"\x55\x89\xE5":
            continue
        records = _record_gap(data, gap_lo, start, string_var)
        if records is None:
            continue
        index = piece_at.get(start)
        if index is None:
            continue
        group = groups[index]
        if not group or group[0].plain:
            continue
        if start not in cut_starts and not any(line.stmt for line in group):
            continue
        head = next((i for i, line in enumerate(group)
                     if line.insn is not None
                     and line.insn.addr == start), None)
        if head is None:
            continue
        lead = group[:head]

        def entry_label(line: _Line) -> bool:
            # The piece's own `@Lxxxx:` entry label (no bytes).
            return line.insn is None and not line.stmt \
                and line.call_to is None and not line.plabel \
                and line.span is None and not line.is_comment \
                and line.defs == (start,)

        def gap_bytes(line: _Line) -> bool:
            # A line standing for bytes inside the record gap: the
            # gap may decode as instructions or as `db` lines, and
            # either way the records replace it.
            return line.span is not None and gap_lo <= line.span[0] \
                and line.span[1] <= start and not line.stmt \
                and line.call_to is None and not line.plabel \
                and not line.defs and not line.refs

        if any(not (gap_bytes(line) or entry_label(line)
                    or line.is_comment)
               for line in lead):
            continue
        covered: Set[int] = set()
        for line in lead:
            if gap_bytes(line):
                covered.update(range(line.span[0], line.span[1]))
        # A record's bytes are either all in the listing or all gone
        # (a converted statement names it and its `db` left with it);
        # a partial overlap means the lines and the tiling disagree.
        if any(0 < sum(1 for b in range(off, off + len(text) + 1)
                       if b in covered) < len(text) + 1
               for off, text in records) \
                or sum(len(text) + 1 for off, text in records
                       if off in covered) != len(covered):
            continue
        if not covered:
            # Every record is already named by a live statement (its
            # `db` left with it): TPC pools them itself, in order.
            continue
        keep = [line for line in lead
                if entry_label(line) or (
                    line.is_comment
                    and "code-referenced Pascal short string"
                    not in line.text
                    and "code at " in line.text)]
        # Every record pools through a dead statement ahead of the
        # piece's own: first use then follows the run's order, and a
        # live statement naming the same literal reuses the pooled
        # copy (probe POLIV in probes/py/poolorder_probe.py).
        pool = [_Line(_pool_statement(text, string_var) or "", stmt=True,
                      extra_cost=float(len(text) + 2))
                for _, text in records]
        if _COMMENTS:
            pool.insert(0, _Line(
                f"  {{ {len(records)} dead statements: they only make TPC "
                f"pool the string records ahead of this procedure and "
                f"generate no code }}", is_comment=True))
        group[:] = keep + pool + group[head:]
        changed.add(index)
    return changed


def _pool_trailing_records(data: bytes, groups: List[List[_Line]],
                           string_var: Optional[str]
                           ) -> Optional[List[_Line]]:
    """Dead statements for a trailing record-only piece, which then goes.

    The records between the last procedure and the main entry are the
    main block's own literal pool. Kept as a `db`-only piece, they land
    ahead of the literals the main block's live statements name, which
    TPC pools after them. Dead statements at the head of the main
    block pool in source order right before the entry, and a live use
    reuses the pooled copy (probes/py/mainpool_probe.py), so the run
    keeps its order. Returns the lines to put at the head of the main
    block (the caller drops the piece), or None when the last
    piece is not exactly the `db` lines of records that tile the bytes
    from the last procedure's end up to the entry.
    """
    if not groups:
        return None
    spans = _procedure_spans(data)
    lo = max((end for _, end in spans), default=0)
    if lo >= len(data):
        return None
    records = _record_gap(data, lo, len(data), string_var)
    group = groups[-1]
    if records is None or any(
            line.span is None and not line.is_comment for line in group):
        return None
    covered: Set[int] = set()
    for line in group:
        if line.span is None:
            continue
        if line.insn is not None or line.stmt or line.refs or line.defs \
                or line.call_to is not None or line.plabel \
                or not lo <= line.span[0] < line.span[1] <= len(data):
            return None
        covered.update(range(line.span[0], line.span[1]))
    # Records a live main-block statement names have no `db` line
    # left (see _pool_leading_records); the rest must be whole.
    if not covered or any(
            0 < sum(1 for b in range(off, off + len(text) + 1)
                    if b in covered) < len(text) + 1
            for off, text in records) \
            or sum(len(text) + 1 for off, text in records
                   if off in covered) != len(covered):
        return None
    pool = [_Line(_pool_statement(text, string_var) or "", stmt=True,
                  extra_cost=float(len(text) + 2))
            for _, text in records]
    if _COMMENTS:
        pool.insert(0, _Line(
            f"  {{ {len(records)} dead statements: they only make TPC "
            f"pool the main block's string records ahead of its entry "
            f"and generate no code }}", is_comment=True))
    return pool


def _dissolve_twins(part: List[_Line]) -> None:
    """Render numeric goto twins no fusion consumed back as asm, in place.

    TPC lowers a standalone `if C then goto L` to `j<not C> +N ; jmp
    L` whatever the distance (probe TGFWD in
    probes/py/twingoto_probe.py), while the twin stands for a header
    ending in one direct `jcc L`. The twin only holds those bytes once
    a fusion folds it (the goto/jmp merge, the and-goto chains), and
    every fusion builds a fresh line; a twin line still standing
    would gain the jmp, so its compare and its jcc go back to asm,
    the jcc naming the Pascal label the twin already declared.
    """
    pos = 0
    while pos < len(part):
        line = part[pos]
        if line.twin_insns is None or len(line.refs) != 1:
            pos += 1
            continue
        target = line.refs[0]
        if not any(insn.branch_target == target
                   for insn in line.twin_insns) \
                or sum(len(insn.raw) for insn in line.twin_insns) \
                != line.nbytes:
            # A fusion rewrote this line in place (a merged goto
            # names another target or covers more bytes): it holds
            # its bytes already.
            pos += 1
            continue
        out: List[_Line] = []
        for insn in line.twin_insns:
            if insn.branch_target == target:
                text = f"    {insn.mnemonic} {_pascal_label_name(target)}"
                refs: Tuple[int, ...] = (target,)
            else:
                text = "    " + basm(insn, {}, None)
                refs = ()
            out.append(_Line(text, nbytes=len(insn.raw), refs=refs,
                             insn=insn, span=(insn.addr, insn.end)))
        part[pos:pos + 1] = out
        pos += len(out)


def _drop_param_frame(part: List[_Line], start: int, end: int,
                      data: bytes = b"") -> bool:
    """Drop the raw `push bp ; mov bp, sp` head and epilogue head of a headered piece.

    A procedure with a parameter header gets TPC's own `55 89 E5` head
    and callee-cleaned tail (`5D C2` under {$G-}, `C9 C2` under
    {$G+} - probes/py/asmparam_probe.py, probes/py/
    gplusregen_probe.py GPA), in `assembler;` and `begin` mode alike,
    so the original frame bytes and the epilogue head ahead of the
    trimmed `ret N` must not land twice. Returns
    False when the piece does not hold them as plain instruction lines
    (no label may sit on them): the caller then keeps the span joined.
    A `leave` epilogue head is a db line (no insn), matched
    through its span against `data` when given.
    """
    def find(addr: int, raws: Tuple[bytes, ...]) -> Optional[int]:
        for pos, line in enumerate(part):
            if line.stmt or line.defs or line.refs:
                continue
            if line.insn is not None and line.insn.addr == addr \
                    and line.insn.raw in raws:
                return pos
            if data and line.span is not None \
                    and line.span[0] == addr \
                    and line.span[1] - addr in (len(r) for r in raws) \
                    and data[addr:line.span[1]] in raws:
                return pos
        return None

    push = find(start, (b"\x55",))
    mov = find(start + 1, (b"\x89\xE5",))
    pop = find(end - 4, (b"\x5D", b"\xC9"))
    if push is None or mov is None or pop is None:
        return False
    for pos in sorted((push, mov, pop), reverse=True):
        del part[pos]
    return True


def _goto_trivial_jumps(group: List[_Line]) -> None:
    """Spell plain asm jumps as `goto` statements, in place.

    A jump whose target already carries a Pascal label in the same
    statement part compiles to the same bytes as its asm line (the
    original bytes came from a TPC-compiled goto; short stays short
    and near stays near in the same layout, see the V1/V2/V3 and LP2
    probes), and `TPC shortens near jumps` gates out the near forms
    that would re-encode (`shortenable_jump`, the same rule
    _try_pascal_label applies). Only pieces already in `begin` mode
    convert: an `assembler;` piece must not gain its first statement
    here (the mode flip re-encodes asm-local labels as Pascal ones -
    see _unshape_asm_only_span_stmts). A conversion must not sever an
    asm-local `@L` pair: such a pair spans one asm run, and a new
    statement cut between its halves is Error 82. Pieces are their
    own statement parts by this point, so the target's plabel
    definition must sit in the same list.
    """
    if not group or group[0].plain:
        return
    if not any(line.stmt for line in group):
        return
    defs: Dict[int, int] = {}
    for idx, line in enumerate(group):
        if line.plabel:
            for target in (line.defs or ()):
                defs[target] = idx
    if not defs:
        return
    local: Dict[str, int] = {}
    users: List[Tuple[int, str]] = []
    for idx, line in enumerate(group):
        text = line.text.strip()
        if text.startswith("@L") and text.endswith(":"):
            local[text[2:-1]] = idx
            continue
        for token in re.findall(r"@L([0-9A-F]{4})", text):
            users.append((idx, token))
    pairs = [(user, local[token]) for user, token in users
             if token in local]
    for idx, line in enumerate(group):
        ins = line.insn
        if ins is None or ins.mnemonic != "jmp" \
                or ins.branch_target is None \
                or ins.branch_target not in defs \
                or shortenable_jump(ins):
            continue
        if not line.text.strip().startswith("jmp") or line.stmt:
            # A `stmt`-flagged jump is a unit-renderer line that
            # sits inside the renderer's own `asm` block (see
            # _splice_pre_entry_unit_spans); a `goto` there is
            # Error 5.
            continue
        if any((user < idx < defin) or (defin < idx < user)
               for user, defin in pairs):
            # The new statement cut must not sever an asm-local
            # pair: promoting it here would rewrite only the users
            # this list can see (the splitter's own promotions run
            # on the whole piece), so a straddling pair keeps the
            # jump as asm instead.
            continue
        line.text = f"  goto {_pascal_label_name(ins.branch_target)};"
        line.stmt = True
        line.refs = (ins.branch_target,)


def _piece_entries(groups: List[List[_Line]]) -> Tuple[Dict[int, int],
                                                       Dict[int, int]]:
    """Map the addresses that enter a span piece to its index.

    Returns (entries, starts): `entries` maps each address that names
    a piece to its index, `starts` maps the index to the piece's first
    emitted byte (the procedure's own entry in the rebuild).

    A piece starts with the const run preceding its span, so the
    procedure block's entry is the piece start; original code targets
    the span start (the procedure's own first instruction), and a
    rebuild's call names the procedure entry plus that offset. Both
    address forms map to one piece, so a body call is convertible in
    the original and reconverts identically in the rebuild (fixed
    point). Converted statement lines carry their shape's start, so a
    span whose head instructions became statements still maps its
    entry; without that the body calls would miss and the piece would
    gain a `begin` call, moving every later segment. A piece with no
    instruction line (a trailing const run) maps only its start.
    """
    entries: Dict[int, int] = {}
    starts: Dict[int, int] = {}
    for index, group in enumerate(groups):
        spans = [line.span for line in group if line.span is not None]
        if not spans:
            continue
        start = min(s0 for s0, _ in spans)
        entries[start] = index
        starts[index] = start
        first_insn = [line.span[0] for line in group
                      if line.span is not None
                      and (line.insn is not None or line.stmt)]
        if first_insn:
            entries[min(first_insn)] = index
    return entries, starts


def _insn_lines(i: Insn, labels: Dict[int, str],
                system_seg: Optional[int],
                code_units: Optional[Dict[int, Tuple[str, str]]],
                far_names: Optional[Dict[int, str]],
                unit_entries: Optional[Dict[int, Dict[int, str]]]
                ) -> List[_Line]:
    """One instruction's emitted lines (the body loop's tail).

    An instruction stays assembled unless a `db_note` rule
    covers it (its bytes then survive as data), and a
    relocated far transfer into a bundled segment stays an
    instruction because it assembles as a linkable
    inter-segment call. Shared with the goto reversion (see
    `_body_items`' suffix selection).
    """
    note = db_note(i, labels, system_seg, far_names)
    if i.far_call is not None and code_units \
            and i.far_call[0] in code_units:
        # A relocated far transfer into a bundled segment
        # assembles as a linkable inter-segment call, so it
        # stays an instruction instead of becoming data.
        return [_Line("    " + basm(i, labels, system_seg,
                                        code_units, far_names,
                                        unit_entries),
                      nbytes=len(i.raw), insn=i)]
    if note is not None:
        out = _db_lines([_data_byte(b) for b in i.raw])
        if _COMMENTS:
            trailed = _trailing_note(out[0].text, i.text, note, 120)
            if trailed is not None:
                out[0] = replace(out[0], text=trailed)
        return out
    refs = ((i.branch_target,) if i.branch_target is not None
            and i.branch_target in labels else ())
    return [_Line("    " + basm(i, labels, system_seg, None,
                                    far_names),
                  nbytes=len(i.raw), refs=refs, insn=i)]


def _body_join_ok(head: _Line, mid: _Line) -> bool:
    """Whether `mid` can join `head`'s line under 127 columns."""
    text = head.text.rstrip()
    if not (text.endswith("then") or text.endswith("do")
            or text.endswith("else") or text.endswith(":")):
        return False
    if mid.defs:
        return False
    return len(text + " " + mid.text.strip()) < 127


def _join_body_line(head: _Line, mid: _Line) -> None:
    """Fold `mid` onto `head`'s line, carrying its metric facts.

    The joined line keeps the header's text and adds the
    statement; the metric adds the dropped line's base and
    statement charge (`_STMT_EXTRA`) so the statement split
    counts the same code as the two-line form. References and
    the goto site ride along.
    """
    head.text = head.text.rstrip() + " " + mid.text.strip()
    head.nbytes += mid.nbytes
    head.extra_cost += mid.extra_cost + 1.5 + _STMT_EXTRA
    head.refs = tuple(head.refs) + tuple(mid.refs)
    if mid.site is not None:
        head.site = mid.site
    if mid.call_to is not None:
        head.call_to = mid.call_to
    if head.span is not None and mid.span is not None:
        head.span = (head.span[0], mid.span[1])


def _elide_begin_end(items: List[_Line]) -> None:
    """Drop the begin-end block around single-statement bodies, in place.

    `if c then S;` compiles byte-identically to the begin-end
    form while metering one statement instead of three, so
    keeping the block only for multi-statement bodies fits
    longer statement parts (probe COSTBEGIN bounds the bare
    structure). Only a lone leaf statement qualifies - never an
    `if` (dangling else), an asm run, or anything carrying a
    label - so pairing, references, and bytes are untouched;
    `goto` and `repeat`/`until` leaves qualify (the block is
    structure, and the bare goto row is the shape the pair
    fusions read). `[output] elide_begin_end` picks the layout:
    `none` keeps the block, `next-line` drops it and keeps the
    statement on its own line, `same-line` also joins the
    statement onto its header while the line stays under 127
    columns. Applies to the main body and the pre-entry pieces
    alike.
    """
    if _ELIDE_BEGIN_END == "none":
        return
    same_line = _ELIDE_BEGIN_END == "same-line"
    seq = items
    while True:
        out: List[_Line] = []
        i = 0
        changed = False
        while i < len(seq):
            line = seq[i]
            mid = seq[i + 1] if i + 1 < len(seq) else None
            end = seq[i + 2] if i + 2 < len(seq) else None
            single = line.stmt and line.text.strip() == "begin"
            fused = line.stmt and not single \
                and line.text.rstrip().endswith(" begin")
            if mid is not None and end is not None and (fused or single) \
                    and (mid.stmt or mid.call_to is not None) \
                    and end.stmt and end.text.strip() == "end;" \
                    and not mid.text.strip().startswith("if "):
                if fused:
                    line.text = line.text.rstrip()[:-len(" begin")]
                    head: Optional[_Line] = line
                else:
                    head = out[-1] if out and out[-1].stmt else None
                if same_line and head is not None \
                        and _body_join_ok(head, mid):
                    _join_body_line(head, mid)
                    if fused:
                        out.append(line)
                elif fused:
                    out.append(line)
                    out.append(mid)
                else:
                    out.append(mid)
                i += 3
                changed = True
                continue
            out.append(line)
            i += 1
        if not changed:
            break
        seq = out
    items[:] = seq


def _then_begin_merged(prev: str, cur: str) -> Optional[str]:
    """`begin` fused onto a preceding `then`/`do` header, fitting 127 columns."""
    if cur.strip() == "begin" \
            and (prev.rstrip().endswith(" then")
                 or prev.lstrip().startswith("for ")
                 and prev.rstrip().endswith(" do")) \
            and len(prev + " begin") <= 127:
        return prev + " begin"
    return None


def _if_cond_parts(line: _Line, excluded: Set[str]) -> Optional[List[str]]:
    """Conjunct list if `line` is a fusable `if...then` header.

    Plain and already-fused `and` headers qualify (the latter
    through their stored parts); or-chain headers (exact members
    of `excluded`) and anything else never do. Exact matching
    keeps string literals containing ` or ` safe.
    """
    if line.insn is not None or line.is_comment or line.defs:
        return None
    if line.text in excluded:
        return None
    stripped = line.text.strip()
    if not stripped.startswith("if ") or not stripped.endswith(" then"):
        return None
    if line.and_parts:
        return list(line.and_parts)
    return [stripped[len("if "):-len(" then")]]


_GOTO_LINE_RE = re.compile(r"^if (.+) then goto (L[0-9A-F]{4});$")


def _orig_direct_branch(data, line: _Line) -> bool:
    """Whether the original bytes `line` covers end in a direct branch.

    Converted goto rows carry the original shape whole: an original
    split lowering (`jcc +2; jmp L`) leaves the jmp's opcode in the
    last bytes, while the direct forms end in a jcc - a genuine goto
    source keeps its own two bytes and must not fuse. `data` is the
    pre-entry byte source (the body path passes None, where rows
    key off emitted stray bytes instead; the guard degrades to
    accept).
    """
    if data is None or line.span is None:
        return True
    lo, hi = line.span
    if hi - 3 >= lo and hi <= len(data) and data[hi - 3] == 0xE9:
        return False
    if hi - 2 >= lo and hi <= len(data) and data[hi - 2] == 0xEB:
        return False
    return True

_NEGATED_OPERATORS = {"<>": "=", "=": "<>", "<=": ">", ">=": "<",
                      "<": ">=", ">": "<="}


def _negated_condition(cond: str) -> Optional[str]:
    """The complement of a single binary condition, else None.

    Only a plain `<operand> <op> <operand>` comparison negates:
    exactly one top-level operator token must appear, operator
    text inside quoted literals never counts (doubled
    apostrophes keep the quote parity intact), and parentheses
    or folded `and`/`or` chains decline - the goto-pair fusion
    needs one conjunct, which an or-chain's complement is not.
    """
    if cond.startswith("("):
        return None
    hits = [m for m in re.finditer(r"(<>|<=|>=|<|>|=)", cond)
            if cond[m.start() - 1:m.start()] == " "
            and cond[m.end():m.end() + 1] == " "]
    if len(hits) != 1:
        return None
    hit = hits[0]
    if cond[:hit.start()].count("'") % 2 == 1:
        return None
    return (cond[:hit.start()].rstrip() + " " + _NEGATED_OPERATORS[hit.group(1)]
            + " " + cond[hit.end():].lstrip())


def _goto_jmp_merge_at(items: List[_Line], idx: int,
                       def_index: Dict[int, int], data=None
                       ) -> Optional[Tuple[int, List[str], List[int],
                                           Tuple[int, ...], int,
                                           Optional[Tuple[int, int]], float]]:
    """`if C then goto A; <asm jmp B>; A:` -> `if <neg C> then goto B;`.

    The render splits TPC's goto lowering `j<inv C> +len(jmp);
    jmp B` when the jump is kept as data (shortenable) or as a
    plain asm line: the fall-through then walks a short jump to
    `A` past the near jump, two bytes the original does not
    carry (the analyzed bodies' if/goto ladders). Folding both back
    into one goto restores the single lowering; the asm bytes
    drop and the `A` definition stays for any other jumper.
    """
    line = items[idx]
    if line.insn is not None or line.is_comment or line.defs \
            or not line.stmt or len(line.refs) != 1:
        return None
    head = _GOTO_LINE_RE.match(line.text.strip())
    if head is None:
        return None
    neg = _negated_condition(head.group(1))
    if neg is None or not _orig_direct_branch(data, line):
        return None
    a = line.refs[0]
    j = idx + 1
    target: Optional[int] = None
    nbytes = line.nbytes
    spans = [line.span]
    drop: List[int] = []
    while j < len(items):
        cand = items[j]
        if cand.plabel and cand.defs == (a,) \
                and cand.text.strip() == f"L{a:04X}:":
            break
        if cand.defs or cand.plabel or cand.stmt or cand.call_to is not None:
            return None
        if cand.insn is not None:
            if cand.insn.mnemonic != "jmp" or len(cand.refs) != 1:
                return None
            target = cand.refs[0]
        elif cand.is_comment:
            found = re.search(r"jmp 0x([0-9a-f]+)", cand.text)
            if found is not None:
                target = int(found.group(1), 16)
        elif not _is_db_line(cand):
            return None
        elif cand.jump_target is not None:
            target = cand.jump_target
        drop.append(j)
        nbytes += cand.nbytes
        spans.append(cand.span)
        j += 1
    if j >= len(items) or target is None or not drop:
        return None
    if nbytes - line.nbytes not in (2, 3):
        return None
    if a == target:
        return None
    # The target needs its definition line somewhere: the Pascal
    # name may still stack over an asm `@L` definition (the
    # declaration machinery adds the Pascal def later), so any
    # def line for the address qualifies.
    if not any(other.defs == (target,) for other in items):
        return None
    indent = line.text[:len(line.text) - len(line.text.lstrip())]
    merged = f"{indent}if {neg} then goto L{target:04X};"
    if len(merged) > 120:
        return None
    span: Optional[Tuple[int, int]] = None
    for candidate in spans:
        if candidate is not None:
            span = candidate if span is None else (
                min(span[0], candidate[0]), max(span[1], candidate[1]))
    removed = _line_cost(line, def_index, idx)
    removed += sum(_line_cost(items[gone], def_index, gone) for gone in drop)
    refs: Tuple[int, ...] = (target,)
    base = nbytes + 1.5 + _cond_extra(f"if {neg} then") + 2.0 * len(refs)
    return (idx, [neg], drop, refs, nbytes, span, removed - base, merged,
            None)


def _goto_and_fusion_at(items: List[_Line], idx: int,
                        def_index: Dict[int, int], data=None
                        ) -> Optional[Tuple[int, List[str], List[int],
                                            Tuple[int, ...], int,
                                            Optional[Tuple[int, int]], float,
                                            Optional[str]]]:
    """`if X then goto L1; if Y then goto L2; L1:` -> one and-goto.

    The render's two gotos cost an inverted skip plus `jmp`
    each; fusing back to `if (<neg X>) and (Y) then goto L2;`
    drops the intermediate transfer. The fused text still lowers
    the last conjunct as an inverted skip plus a (short) `jmp`,
    not the original's direct conditional past the transfer:
    probes ANDGOTO and VN_ANDGOTO2 (probes/py/vn_andgoto2_probe.py,
    7.01: folded and nested spellings both `jne +2; eb`, never
    `je L`) keep that miss open - the dispatch pieces' direct
    `je` rows await a source form. The stacked label definition
    stays for other jumpers.
    """
    first = items[idx]
    if first.insn is not None or first.is_comment or first.defs \
            or not first.stmt or len(first.refs) != 1:
        return None
    head = _GOTO_LINE_RE.match(first.text.strip())
    if head is None:
        return None
    neg = _negated_condition(head.group(1))
    if neg is None or idx + 2 >= len(items) \
            or not _orig_direct_branch(data, first):
        return None
    second = items[idx + 1]
    if second.insn is not None or second.is_comment or second.defs \
            or not second.stmt or len(second.refs) != 1:
        return None
    head2 = _GOTO_LINE_RE.match(second.text.strip())
    if head2 is None:
        return None
    y = head2.group(1)
    if y.startswith("("):
        return None
    join = first.refs[0]
    far = second.refs[0]
    lab = items[idx + 2]
    if not lab.plabel or lab.defs != (join,) \
            or lab.text.strip() != f"L{join:04X}:":
        return None
    indent = first.text[:len(first.text) - len(first.text.lstrip())]
    merged = f"{indent}if ({neg}) and ({y}) then goto L{far:04X};"
    if len(merged) > 120:
        return None
    refs: Tuple[int, ...] = (far,)
    nbytes = first.nbytes + second.nbytes
    span: Optional[Tuple[int, int]] = None
    for candidate in (first.span, second.span):
        if candidate is not None:
            span = candidate if span is None else (
                min(span[0], candidate[0]), max(span[1], candidate[1]))
    removed = _line_cost(first, def_index, idx)
    removed += _line_cost(second, def_index, idx + 1)
    base = nbytes + 1.5 + _cond_extra(f"if ({neg}) and ({y}) then")
    base += 2.0 * len(refs)
    return (idx, [neg, y], [idx + 1], refs, nbytes, span, removed - base,
            merged, None)


def _goto_head_fusion(items: List[_Line], idx: int, k: int, target: int,
                      head_parts: List[str], goto_parts: List[str],
                      gotos: List[int], nbytes: int,
                      spans: List[Optional[Tuple[int, int]]],
                      def_index: Dict[int, int]
                      ) -> Optional[Tuple[int, List[str], List[int],
                                          Tuple[int, ...], int,
                                          Optional[Tuple[int, int]], float]]:
    """Fuse a head wrapper with the goto run before a separated region.

    Shape `[if H then][begin][if C1 then goto L;]...[R][tail][end;]
    [L:]`: a region `R` separates the run from the tail, so the
    tail cannot join the conjunct list (its condition would
    evaluate before `R`, reordering bytes). The head's braces
    carry the fused statement instead: the head's line becomes
    `if (H) and (C1')...`, `R` and the tail ride inside it, only
    the gotos drop. Every false branch still targets the label's
    byte, and the head's brace pair keeps the metric positions.
    """
    n = idx - 2
    # The head's closer is the first `end;` at depth zero past the
    # run; the label (or another closer) must follow it.
    q = k
    depth = 0
    lab_idx = None
    while q < len(items):
        cand = items[q]
        if cand.stmt and not cand.is_comment and cand.insn is None:
            body_text = cand.text.strip()
            if body_text == "begin":
                depth += 1
            elif body_text == "end;":
                if depth == 0:
                    lab_idx = q + 1
                    break
                depth -= 1
        q += 1
    while lab_idx is not None:
        if lab_idx >= len(items):
            lab_idx = None
            break
        nxt = items[lab_idx]
        if nxt.stmt and not nxt.is_comment and nxt.insn is None \
                and nxt.text.strip() == "end;":
            lab_idx += 1
            continue
        break
    if lab_idx is None or lab_idx >= len(items):
        return None
    lab = items[lab_idx]
    if not lab.plabel or lab.defs != (target,) \
            or lab.text.strip() != f"L{target:04X}:":
        return None
    parts = list(head_parts) + list(goto_parts)
    indent = items[n].text[:len(items[n].text) - len(items[n].text.lstrip())]
    merged = indent + "if " + " and ".join(f"({part})" for part in parts) \
        + " then"
    if len(merged) > 120:
        return None
    refs: Tuple[int, ...] = items[n].refs
    nbytes += items[n].nbytes
    spans.append(items[n].span)
    span: Optional[Tuple[int, int]] = None
    for candidate in spans:
        if candidate is not None:
            span = candidate if span is None else (
                min(span[0], candidate[0]), max(span[1], candidate[1]))
    removed = sum(_line_cost(items[gone], def_index, gone) for gone in gotos)
    removed += _line_cost(items[n], def_index, n)
    base = nbytes + 1.5 + _cond_extra(
        "if " + " and ".join(f"({part})" for part in parts) + " then")
    base += 2.0 * len(refs)
    return (n, parts, gotos, refs, nbytes, span, removed - base, None, None)


def _goto_pair_fusion_at(items: List[_Line], idx: int,
                         def_index: Dict[int, int],
                         excluded: Set[str], data=None
                         ) -> Optional[Tuple[int, List[str], List[int],
                                             Tuple[int, ...], int,
                                             Optional[Tuple[int, int]], float]]:
    """One label-sharing goto-pair fusion at `idx`, else None.

    Matches `[if C1 then goto L;]... [if C then]` where the
    label `L` is defined right after the last condition's body
    (blocked, or the single statement _elide_begin_end leaves in
    body pieces): the original compiler threaded each false
    branch directly to `L`, while TPC compiles `if C then
    goto L` as an inverted skip plus `jmp L` (probe GOTOP), so
    the pair costs two bytes per rung. The fused header keeps
    the inner header's line; the goto lines drop; the label
    definition line stays (kept jumps may still name it -
    `_drop_dead_plabels` removes only true orphans). Conditions
    must negate singly (see _negated_condition) and the merged
    header must fit the strict listing width.
    """
    line = items[idx]
    if line.insn is not None or line.is_comment or line.defs \
            or not line.stmt or len(line.refs) != 1:
        return None
    stripped = line.text.strip()
    head = _GOTO_LINE_RE.match(stripped)
    if head is None:
        return None
    target = line.refs[0]
    first = _negated_condition(head.group(1))
    if first is None or not _orig_direct_branch(data, line):
        return None
    parts = [first]
    gotos = [idx]
    nbytes = line.nbytes
    spans = [line.span]
    k = idx + 1
    while k < len(items):
        nxt = items[k]
        nxt_head = (_GOTO_LINE_RE.match(nxt.text.strip())
                    if nxt.insn is None and not nxt.is_comment
                    and not nxt.defs and nxt.stmt else None)
        if nxt_head is None or nxt.refs != (target,):
            break
        neg = _negated_condition(nxt_head.group(1))
        if neg is None or not _orig_direct_branch(data, nxt):
            return None
        parts.append(neg)
        gotos.append(k)
        nbytes += nxt.nbytes
        spans.append(nxt.span)
        k += 1
    if k + 1 >= len(items):
        return None
    inner = items[k]
    inner_parts = _if_cond_parts(inner, excluded)
    if inner_parts is None:
        # A region separates the goto chain from the label's body:
        # the head wrapper's braces carry the fused statement
        # (`if (H) and (C1') then begin R...; <tail> end;`), so the
        # tail stays a nested statement and only the gotos drop.
        if idx >= 2 and items[idx - 1].text.strip() == "begin":
            head = items[idx - 2]
            head_parts = _if_cond_parts(head, excluded)
            if head_parts is not None:
                return _goto_head_fusion(
                    items, idx, k, target, head_parts, parts, gotos,
                    nbytes, spans, def_index)
        # Head-less arm with a region before the label: the original
        # was a structured body (`if A then goto L; R; L:` came from
        # the direct `jcc L; R; L`). Braces are inserted around `R`
        # and the run fuses into `if (<conjuncts>) then begin R end;`.
        # Trailing closers of an enclosing gate (a near `and`-chain
        # head that wraps a tail whole) emit no
        # bytes between `R` and the label: they stay in place and
        # the inserted brace pair nests inside them.
        lab_idx = None
        closer_idx = None
        q = k
        depth = 0
        while q < len(items):
            cand = items[q]
            if cand.plabel and cand.defs == (target,) \
                    and cand.text.strip() == f"L{target:04X}:":
                if depth == 0:
                    lab_idx = q
                break
            if cand.stmt and not cand.is_comment and cand.insn is None:
                body_text = cand.text.strip()
                if body_text == "begin":
                    depth += 1
                elif body_text == "end;":
                    if depth == 0:
                        if closer_idx is None:
                            closer_idx = q
                    else:
                        depth -= 1
                elif body_text == "repeat":
                    depth += 1
                elif body_text.startswith("until "):
                    if depth == 0:
                        return None
                    depth -= 1
            if cand.stmt and not cand.is_comment \
                    and len(cand.refs) == 1 and cand.refs[0] == target \
                    and _GOTO_LINE_RE.match(cand.text.strip()):
                return None
            q += 1
        if lab_idx is None or lab_idx <= k:
            return None
        if closer_idx is not None \
                and any(not (cand.stmt and not cand.is_comment
                             and cand.insn is None
                             and cand.text.strip() == "end;")
                        for cand in items[closer_idx:lab_idx]):
            # Only trailing closers may follow `R`: anything else
            # between them and the label would land outside the
            # inserted braces and break the threading.
            return None
        indent = line.text[:len(line.text) - len(line.text.lstrip())]
        parts_text = " and ".join(f"({part})" for part in parts) \
            if len(parts) > 1 else parts[0]
        merged = indent + "if " + parts_text + " then"
        if len(merged) > 120:
            return None
        begin_line = _Line(indent + "  begin", stmt=True)
        end_line = _Line(indent + "end;", stmt=True)
        span: Optional[Tuple[int, int]] = None
        for candidate in spans:
            if candidate is not None:
                span = candidate if span is None else (
                    min(span[0], candidate[0]), max(span[1], candidate[1]))
        removed = sum(_line_cost(items[gone], def_index, gone)
                      for gone in gotos)
        base = nbytes + 1.5 + _cond_extra(merged) + 7.0
        return (idx, parts, [g for g in gotos if g != idx], (), nbytes,
                span, removed - base, merged,
                (begin_line, end_line,
                 items[closer_idx if closer_idx is not None
                       else lab_idx]))
        return None
    pos = k + 1
    if items[pos].text.strip() == "begin":
        depth = 1
        pos += 1
        while pos < len(items):
            cand = items[pos]
            if cand.stmt and not cand.is_comment and cand.insn is None:
                body_text = cand.text.strip()
                if body_text == "begin":
                    depth += 1
                elif body_text == "end;":
                    depth -= 1
                    if depth == 0:
                        break
            pos += 1
        else:
            return None
    else:
        # Single-statement body (body pieces only, post-elision):
        # one leaf line, never a structure opener.
        leaf = items[pos]
        if (not (leaf.stmt or leaf.call_to is not None)
                or (leaf.insn is None and leaf.text.strip() in
                    ("begin", "end;", "asm", "repeat"))):
            return None
    if pos + 1 >= len(items):
        return None
    # Trailing closers of enclosing structured gates stay in place
    # (their `end;` lines emit nothing), so the label may sit past
    # them: `if H then begin <pair> end; L:` keeps H's braces as
    # the fused statement's, and every false branch still targets
    # the label's byte.
    q = pos + 1
    while q < len(items):
        closer = items[q]
        if closer.stmt and not closer.is_comment \
                and closer.insn is None \
                and closer.text.strip() == "end;":
            q += 1
            continue
        break
    if q >= len(items):
        return None
    lab = items[q]
    if not lab.plabel or lab.defs != (target,) \
            or lab.text.strip() != f"L{target:04X}:":
        return None
    parts.extend(inner_parts)
    indent = inner.text[:len(inner.text) - len(inner.text.lstrip())]
    merged = indent + "if " + " and ".join(f"({part})" for part in parts) \
        + " then"
    if len(merged) > 120:
        return None
    refs: Tuple[int, ...] = inner.refs
    for gone in gotos:
        for ref in items[gone].refs:
            if ref != target and ref not in refs:
                refs = refs + (ref,)
    nbytes += inner.nbytes
    spans.append(inner.span)
    span: Optional[Tuple[int, int]] = None
    for candidate in spans:
        if candidate is not None:
            span = candidate if span is None else (
                min(span[0], candidate[0]), max(span[1], candidate[1]))
    removed = sum(_line_cost(items[gone], def_index, gone) for gone in gotos)
    removed += _line_cost(inner, def_index, k)
    base = nbytes + 1.5 + _cond_extra(
        "if " + " and ".join(f"({part})" for part in parts) + " then")
    base += 2.0 * len(refs)
    return (k, parts, gotos, refs, nbytes, span, removed - base, None, None)


def _fuse_and_ifs(items: List[_Line], excluded: Set[str], data=None) -> None:
    """Fuse nested `if...then begin...end` into `and` chains, in place.

    A braced `if` whose body is exactly one braced `if` becomes a
    single `if (A) and (B) then` over the inner body; chains
    flatten over fixpoint passes. Probes ANDMATRIX (in
    probes/py/andmatrix_probe.py and the inline round below)
    prove the parenthesized lowering byte-identical to nesting
    for every polarity, relation, string compare and depth, so
    only or-chain headers (unprobed combinations) stay nested.
    The metric stays exact: the fused line carries the removed
    lines' charges (see _line_cost), hence splits never move.
    """
    changed = True
    while changed:
        changed = False
        # One def index per pass; bottom-up application keeps
        # earlier lines' forward/backward relations exact (only
        # order-preserving deletions past them occur, and no
        # label definition line is ever removed).
        def_index: Dict[int, int] = {}
        for idx, line in enumerate(items):
            for target in line.defs:
                def_index[target] = idx
        i = len(items) - 1
        while i >= 0:
            outer = _and_fusion_at(items, i, def_index, excluded,
                                   data)
            if outer is None:
                i -= 1
                continue
            (o_hdr, parts, drop, refs, nbytes, span, extra, text,
             insert) = outer
            fused = items[o_hdr]
            if text is None:
                text = (" " * (len(fused.text) - len(fused.text.lstrip()))
                        + "if " + " and ".join(f"({part})" for part in parts)
                        + " then")
                fused.and_parts = tuple(parts)
            fused.text = text
            fused.nbytes = nbytes
            fused.refs = refs
            fused.span = span
            fused.extra_cost = extra
            for pos in sorted(drop, reverse=True):
                del items[pos]
            if insert is not None:
                begin_line, end_line, before = insert
                at = next((i2 for i2, ln in enumerate(items)
                           if ln is before), None)
                if at is not None:
                    items.insert(at, end_line)
                fused_at = next(i2 for i2, ln in enumerate(items)
                                if ln is fused)
                items.insert(fused_at + 1, begin_line)
            changed = True
            i = o_hdr - 1


def _and_fusion_at(items: List[_Line], idx: int, def_index: Dict[int, int],
                   excluded: Set[str], data=None
                   ) -> Optional[Tuple[int, List[str], List[int],
                                       Tuple[int, ...], int,
                                       Optional[Tuple[int, int]], float]]:
    """One fusion at `idx`: outer header index plus the merged facts.

    Matches [header][begin][header][begin]...[end][end] with exact
    adjacency (labels, comments and any other line in the seams
    veto), the inner body arbitrary and preserved. Headers are
    plain or already-fused `and` chains, never or-chain lines.
    Label-sharing goto pairs ride the same return contract through
    _goto_pair_fusion_at (the fused header replaces the inner
    header's line).
    Returns the outer index, the joint conjunct list, doomed
    line positions, refs union, byte sum, spanned range and the
    carried metric that keeps the split model exact.
    """
    def bare(line: _Line, word: str) -> bool:
        return bool(line.stmt) and not line.is_comment \
            and line.insn is None and not line.defs \
            and line.text.strip() == word
    pair = _goto_pair_fusion_at(items, idx, def_index, excluded, data)
    if pair is not None:
        return pair
    merged = _goto_jmp_merge_at(items, idx, def_index, data)
    if merged is not None:
        return merged
    andgoto = _goto_and_fusion_at(items, idx, def_index, data)
    if andgoto is not None:
        return andgoto
    if idx + 5 >= len(items):
        return None
    outer, obeg, inner, ibeg = (items[idx], items[idx + 1],
                                items[idx + 2], items[idx + 3])
    if not bare(obeg, "begin") or not bare(ibeg, "begin"):
        return None
    outer_parts = _if_cond_parts(outer, excluded)
    inner_parts = _if_cond_parts(inner, excluded)
    if outer_parts is None or inner_parts is None:
        return None
    if outer.defs or inner.defs:
        return None
    # Inner end: brace depth over statement begin/end lines
    # (asm `end;` closers render later and never appear here).
    depth = 1
    pos = idx + 4
    while pos < len(items):
        stripped = items[pos].text.strip()
        if items[pos].stmt and not items[pos].is_comment \
                and items[pos].insn is None:
            if stripped == "begin":
                depth += 1
            elif stripped == "end;":
                depth -= 1
                if depth == 0:
                    break
            elif depth == 1 and stripped.startswith("end else"):
                # The inner `if` owns an else: fusing would hang it
                # on the joint condition (taken when the OUTER test
                # fails), a different program.
                return None
        pos += 1
    else:
        return None
    iend = pos
    if iend + 1 >= len(items) or not bare(items[iend + 1], "end;"):
        return None
    oend = iend + 1
    parts = outer_parts + inner_parts
    # The listing wraps at 120 columns (see _emit_db_lines),
    # stricter than TPC's 127; the later `then begin`
    # fusion may append ` begin`, so the fused header alone
    # must already fit (units veto the same way).
    indent = items[idx].text[:len(items[idx].text)
                             - len(items[idx].text.lstrip())]
    merged = indent + "if " + " and ".join(f"({part})" for part in parts) \
        + " then"
    if len(merged) > 120:
        return None
    doomed = [idx + 2, idx + 3, iend]
    refs: Tuple[int, ...] = outer.refs
    for target in inner.refs:
        if target not in refs:
            refs = refs + (target,)
    nbytes = outer.nbytes + inner.nbytes
    span: Optional[Tuple[int, int]] = None
    for candidate in (outer.span, inner.span):
        if candidate is not None:
            span = candidate if span is None else (
                min(span[0], candidate[0]), max(span[1], candidate[1]))
    removed = sum(_line_cost(items[pos], def_index, pos) for pos in doomed)
    removed += _line_cost(outer, def_index, idx)
    base = nbytes + 1.5 + _cond_extra(
        "if " + " and ".join(f"({part})" for part in parts) + " then")
    base += 2.0 * len(refs)
    return (idx, parts, doomed, refs, nbytes, span, removed - base, None,
            None)


def _goto_merged_id(text: str, head: _Line, jmp: _Line) -> _Line:
    """Identity of an `if C then goto L;` fused from a header and jmp.

    The fused line covers the header's compare/branch bytes and the
    jmp's transfer bytes (contiguous: the jmp is the header's sole
    body), so it meters the header's `if` extra over the sum of both
    byte counts and carries the goto's target as its only label edge
    (the header's own skip target folds into the structural `end;`,
    which names no label).
    """
    span = None
    if head.span is not None and jmp.span is not None:
        span = (head.span[0], jmp.span[1])
    return _Line(text, nbytes=head.nbytes + jmp.nbytes,
                 span=span, refs=jmp.refs, defs=head.defs,
                 stmt=True)


def _and_merged_id(text: str, outer: _Line, inner: _Line,
                   parts: tuple = ()) -> _Line:
    """Identity of an `if (A) and (B) then` fused from two headers.

    The fused line covers the outer header's compare/branch bytes and
    the inner header's (contiguous: the inner header is the outer
    body's first instruction), so it meters the outer header's `if`
    extra over the sum of both byte counts and keeps the outer
    header's label edges (the inner header's skip target folds into
    the consumed inner `end;`). `parts` keeps the conjuncts so
    line recovery can split the header back apart (see tpulines).
    """
    span = None
    if outer.span is not None and inner.span is not None:
        span = (outer.span[0], inner.span[1])
    return _Line(text, nbytes=outer.nbytes + inner.nbytes,
                 span=span, refs=outer.refs, defs=outer.defs,
                 stmt=True, and_parts=tuple(parts))


def _goto_peephole(lines: List[str], excluded: Set[str],
                   ids: Optional[List[_Line]] = None) -> None:
    """Collapse then-blocks with a sole labeled jump to `goto`, in place.

    `if C then begin asm jmp L end; end;` (or the fused
    `if C then begin` single-line head) becomes
    `if C then goto L;`: TPC picks the transfer encoding by
    distance either way (probe WG), so the bundle gate holds
    the bytes. Only exact-adjacency single-jump bodies with a
    Pascal label (`jmp Lxxxx`, never db) qualify. Or-chain
    headers stay out: exact members via `excluded`, and any
    head containing `") or ("` (every multi-disjunct header
    parenthesizes its disjuncts - their goto lowering
    trampolines, probes SGOTO/ORG70). Runs before
    _fuse_and_strings in units, so only simple headers meet
    it there; main runs it on fused output.
    """
    i = 0
    while i + 4 < len(lines):
        head = lines[i]
        if head in excluded or ") or (" in head:
            i += 1
            continue
        stripped = head.strip()
        if stripped.endswith(" then begin"):
            # Fused single-line header: five-line window, no
            # `begin` line.
            window = lines[i:i + 5]
            if len(window) < 5:
                i += 1
                continue
            _, asm, jmp, aend, oend = window
            tail = len(" then begin")
            chop = 5
        elif stripped.endswith(" then"):
            window = lines[i:i + 6]
            if len(window) < 6 or window[1].strip() != "begin":
                i += 1
                continue
            _, _, asm, jmp, aend, oend = window
            tail = len(" then")
            chop = 6
        else:
            i += 1
            continue
        if not stripped.startswith("if ") or asm.strip() != "asm" \
                or aend.strip() != "end;" or oend.strip() != "end;":
            i += 1
            continue
        jm = re.match(r"^jmp (L[0-9A-F]{4})$", jmp.strip())
        if jm is None:
            i += 1
            continue
        indent = head[:len(head) - len(head.lstrip())]
        merged = (indent + "if " + stripped[len("if "):-tail]
                  + f" then goto {jm.group(1)};")
        if len(merged) > 127:
            i += 1
            continue
        if ids is not None:
            # The fused line is the header's compare/branch plus the
            # jmp's transfer; the jmp sits at i+chop-3 (the window is
            # [head, (begin), asm, jmp, aend, oend]).
            jmp_idx = i + chop - 3
            ids[i] = _goto_merged_id(merged, ids[i], ids[jmp_idx])
        lines[i] = merged
        del lines[i + 1:i + chop]
        if ids is not None:
            del ids[i + 1:i + chop]
        i += 1


def _fuse_and_strings(lines: List[str], excluded: Set[str],
                      ids: Optional[List[_Line]] = None) -> None:
    """Fuse nested `if...then begin...end` into `and` chains, in place.

    Text-only twin of `_fuse_and_ifs` for unit span sources (no
    metric: units never split on Error 124). Conjuncts ride a
    parallel list in lockstep with the lines (no stale indices
    by construction); or-chain header texts stay out exactly.
    Brace depth tracks an `asm` state past comment lines, since
    unit BASM blocks render inline here.
    """
    parts: List[Optional[List[str]]] = []
    for line in lines:
        stripped = line.strip()
        if line.lstrip().startswith("{") or line in excluded \
                or not stripped.startswith("if ") \
                or not stripped.endswith(" then"):
            parts.append(None)
        else:
            # Simple headers parse atomically (never split: a
            # literal may itself contain `and`); fused headers
            # below extend through this same list in lockstep.
            parts.append([stripped[len("if "):-len(" then")]])
    changed = True
    while changed:
        changed = False
        i = len(lines) - 1
        while i >= 0:
            hit = _and_string_at(lines, parts, i)
            if hit is None:
                i -= 1
                continue
            o_hdr, joint, drop = hit
            indent = lines[o_hdr][:len(lines[o_hdr])
                                  - len(lines[o_hdr].lstrip())]
            merged = indent + "if " + " and ".join(
                f"({part})" for part in joint) + " then"
            lines[o_hdr] = merged
            parts[o_hdr] = joint
            if ids is not None:
                # The fused line covers the outer header's bytes
                # plus the inner header's (drop[0]: the inner
                # header, the first doomed line); the inner
                # begin/end and the consumed inner `end;` are
                # structural and carry no bytes.
                ids[o_hdr] = _and_merged_id(merged, ids[o_hdr],
                                            ids[drop[0]], tuple(joint))
            for pos in sorted(drop, reverse=True):
                del lines[pos]
                del parts[pos]
                if ids is not None:
                    del ids[pos]
            changed = True
            i = o_hdr - 1


def _and_string_at(lines: List[str], parts: List[Optional[List[str]]],
                   idx: int) -> Optional[Tuple[int, List[str], List[int]]]:
    """One fusion at `idx`: outer header index, conjuncts, doomed lines."""
    if idx + 5 >= len(lines):
        return None
    if parts[idx] is None or parts[idx + 2] is None:
        return None
    if lines[idx + 1].strip() != "begin" \
            or lines[idx + 3].strip() != "begin":
        return None
    depth = 1
    in_asm = False
    pos = idx + 4
    while pos < len(lines):
        stripped = lines[pos].strip()
        if lines[pos].lstrip().startswith("{"):
            pos += 1
            continue
        if stripped == "asm":
            in_asm = True
        elif stripped == "end;" and in_asm:
            in_asm = False
        elif not in_asm and stripped == "begin":
            depth += 1
        elif not in_asm and stripped == "end;":
            depth -= 1
            if depth == 0:
                break
        elif not in_asm and depth == 1 \
                and stripped.startswith("end else"):
            # The inner `if` owns an else: fusing would hang it on
            # the joint condition (taken when the OUTER test fails),
            # a different program.
            return None
        pos += 1
    else:
        return None
    iend = pos
    if iend + 1 >= len(lines) or lines[iend + 1].strip() != "end;":
        return None
    joint = parts[idx] + parts[idx + 2]
    merged = lines[idx][:len(lines[idx]) - len(lines[idx].lstrip())] \
        + "if " + " and ".join(f"({part})" for part in joint) + " then"
    if len(merged) > 127:
        return None
    return (idx, joint, [idx + 2, idx + 3, iend])


def _fuse_then_begin(lines: List[_Line]) -> None:
    """Fuse `begin` onto a preceding `if...then` header, in place.

    Whitespace-only: TPC ignores line breaks outside the
    127-column Error 11 limit, which the merge refuses to cross.
    Only `then` headers qualify (top-level and procedure `begin`
    lines never follow one), comments and instructions never
    match, and the header keeps its flags, so label edges,
    spans, and calls ride along untouched. Runs after
    `_elide_begin_end`, so elided single statements never fuse.
    """
    out: List[_Line] = []
    for line in lines:
        if (out and not line.is_comment and line.insn is None
                and not out[-1].is_comment and out[-1].insn is None
                and not out[-1].text.strip().startswith("db ")):
            merged = _then_begin_merged(out[-1].text, line.text)
            if merged is not None:
                out[-1].text = merged
                continue
        out.append(line)
    lines[:] = out


def _drive_scan(count: int,
                rows: List[Tuple[str, Callable[[int], object]]],
                skip: Optional[Callable[[int], bool]] = None
                ) -> Optional[bool]:
    """Position-major single pass over attempt rows (shared scan driver).

    Each row tries its shapes at one position and answers with a
    verdict: ("commit", stop) claims through stop, "next" falls
    through to the next row, "skip" advances one position,
    "abort" fails the whole scan. Positions the `skip`
    predicate claims are bypassed (consumed ranges). True on
    a clean pass, None on abort. Units drive their shape
    table through it; main drives its simple-scan rows the
    same way, with arbitration passes staying explicit -
    those need the global candidate picture, which no row
    can see.
    """
    pos = 0
    while pos < count:
        if skip is not None and skip(pos):
            pos += 1
            continue
        for _, attempt in rows:
            verdict = attempt(pos)
            if verdict == "next":
                continue
            if verdict == "skip":
                pos += 1
            elif verdict == "abort":
                return None
            else:
                pos = verdict[1]
            break
        else:
            pos += 1
    return True


def _body_items(split: Split, labels: Dict[int, str],
                system_seg: Optional[int],
                code_units: Optional[Dict[int, Tuple[str, str]]] = None,
                far_names: Optional[Dict[int, str]] = None,
                entries: Optional[Dict[int, int]] = None,
                starts: Optional[Dict[int, int]] = None,
                var_names: Optional[Dict[int, Tuple[str, str]]] = None,
                unit_entries: Optional[Dict[int, Dict[int, str]]] = None,
                helpers: Optional[Dict[int, HelperShape]] = None,
                literals: Optional[Dict[int, bytes]] = None,
                hoisted: Optional[Set[int]] = None,
                sigs: Optional[Dict[int, Dict[int, "Signature"]]] = None,
                unit_ifaces: Optional[Dict[Tuple[int, int], Tuple]] = None,
                goto_skip: Optional[Set[int]] = None,
                writes: Optional[Dict[int, Tuple[
                    int, Tuple[Tuple[str, int], ...], bool, int,
                    Tuple[int, ...], str]]] = None,
                pre_insns: Optional[Dict[int, List[Insn]]] = None,
                cond_drops: Optional[Set[int]] = None,
                headered: FrozenSet[int] = frozenset(),
                string_caps: Optional[Dict[int, int]] = None,
                record_layouts: Optional[Dict[int, Tuple[
                    int, int, Tuple[Tuple[int, str, Optional[int]],
                                     ...]]]] = None,
                ) -> List[_Line]:
    """Main-block lines: labels, data fallbacks, instructions, and statements.

    `headered` names the pieces that own a parameter header: a bare
    `Name;` call would lack their arguments (Error 88), so a call
    into one stays an `asm call` that keeps the caller's own pushes.

    `goto_skip` names goto-dispatch head addresses to leave as
    assembler bytes: a converted far jump pins every cut up to its
    exit (see _BlockedByFarGoto), so the splitter empties this set
    into it and the body is rebuilt until it splits.

    `writes` carries the body Write/WriteLn sites _body_write_sites
    recognized (item 4): each becomes a Pascal statement, and the
    records only its converted ranges name drop from the pre-entry
    db listing (drop+hoist - TPC pools them at the part head).

    `cond_drops` collects the record offsets of converted body
    string compares, mirroring _owned_cond_literals: the statement
    names the literal, so the main block pools the record at its
    part head and a pre-entry db copy would double it in place. A
    record drops only while every `mov di` namer on either side sits
    inside a converted range - the body side checks the addresses
    this scan converted, and any pre-entry namer vetoes the drop,
    since only the containing statement's pooling keeps a raw
    reference's bytes at their original offset - so a raw site
    keeps its db copy.

    A word constant store to a known global (see word_const_assign)
    becomes a Pascal `Gxxxx := N;` line instead of its `mov` bytes:
    the probe proves the codegen identical, signedness follows the
    variable kind (Integer renders high-bit values negative), and
    the line meters like the instruction it replaces, so splits
    do not move (Pascal-statement Error124 calibration by probe
    is still pending). Without `var_names` nothing converts.

    A near call whose target is a span piece (see _piece_entries)
    becomes a real call instead of `db` bytes: the plain
    `TPD_CODE_PREFIX_NN;` form when the original called the piece
    start, the `asm call TPD_CODE_PREFIX_NN + Kh end;` form when it
    called past the piece's const run, whose length K the procedure
    entry points at. The call keeps the piece referenced from the
    main block at the same 3-byte cost the data form had, so the
    `begin` block only has to call the pieces nothing else reaches.
    """
    items: List[_Line] = []
    # Random(limit) sites (see random_call): straight-line shapes
    # only. A site converts when its result - and, for the variable
    # limit, its limit - names a known word/integer global, and no
    # consumed instruction past the first carries a label (a branch
    # into the middle would lose its target). Overlapping matches
    # keep the first; anything else stays bytes. Arithmetic tails
    # (probe RNDAR in probes/py/randar_probe.py) extend the plain
    # form: head, word operations on the ax result, then the
    # store - all globals, rendered as one expression.
    readln_sites: Dict[int, Tuple[int, str, str, int]] = {}
    consumed: Set[int] = set()
    random_sites: Dict[int, Tuple[str, str, int, int]] = {}
    random_expr_sites: Dict[int, Tuple[str, int]] = {}
    trivial_sites: Dict[int, Tuple[str, str, int]] = {}
    or_folds: Dict[int, List[str]] = {}
    or_taken: Dict[int, List[int]] = {}
    # Body Write/WriteLn sites (item 4, see _body_write_sites):
    # consumed ahead of every other scan so no recognizer can
    # match inside a converted shape.
    write_sites: Dict[int, Tuple[int, Tuple[Tuple[str, int], ...],
                                    bool, int, Tuple[int, ...],
                                    str]] = {}
    if writes:
        write_sites.update(writes)
        for _, _, _, _, taken, _ in write_sites.values():
            consumed.update(taken)
    call_sites: Dict[int, Tuple[str, int]] = {}
    readint_sites: Dict[int, Tuple[int, str, str, bool, int]] = {}
    close_sites: Dict[int, Tuple[int, str, int]] = {}
    randomize_sites: Dict[int, int] = {}
    arith_sites: Dict[int, Tuple[str, str, int]] = {}
    def attempt_random(pos):
        first = split.body[pos].addr
        got = random_call(split.body, pos, helpers)
        if got is None:
            return "next"
        var_off, limit, is_var, inc, callee, length = got
        if callee != ("helper", "random_limit"):
            # Signature-wide slot (probe SIGRAND in
            # probes/py/sigrand_probe.py); only the helper
            # callee renders - unit and near callees need
            # signature recovery, so those shapes stay bytes.
            return "next"
        entry = var_names.get(var_off)
        if entry is None or entry[1] not in ("word", "integer"):
            return "next"
        if is_var:
            lentry = var_names.get(limit)
            if lentry is None or lentry[1] not in ("word", "integer"):
                return "next"
            limit_text = lentry[0]
        else:
            limit_text = str(limit)
        taken = [first]
        cost = len(split.body[pos].raw)
        m = pos + 1
        while cost < length and m < len(split.body):
            taken.append(split.body[m].addr)
            cost += len(split.body[m].raw)
            m += 1
        if cost != length or any(addr in labels for addr in taken[1:]):
            return "next"
        random_sites[first] = (entry[0], limit_text, inc, length)
        consumed.update(taken)
        return ("commit", pos + len(taken))

    def _main_random_limit_text(kind, value, addend=0, computed=0):
        if kind == "imm":
            base = str(value)
        elif kind in ("mem", "varpush"):
            lentry = var_names.get(value)
            if lentry is None or lentry[1] not in ("word", "integer"):
                return None
            base = lentry[0]
            if computed:
                base = f"{base} + {computed}"
        elif kind in ("byte", "cbwbyte"):
            lentry = var_names.get(value)
            if lentry is None or lentry[1] not in ("byte", "shortint"):
                return None
            base = lentry[0]
            if kind == "cbwbyte" or lentry[1] == "shortint":
                base = f"ShortInt({base})"
        else:
            return None
        text = f"Random({base})"
        if addend:
            text += f" + {addend}"
        return text

    def _main_random_tail_text(ops):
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
                aentry = var_names.get(op[2])
                if aentry is None or aentry[1] not in (
                        "byte", "word", "integer"):
                    return None
                parts.append(f" {'+' if op[0] == 'add' else '-'} "
                             f"{aentry[0]}")
            elif op[0] == "shl":
                parts.append(" * 2")
            elif op[0] == "mul":
                aentry = var_names.get(op[1])
                if aentry is None or aentry[1] not in (
                        "word", "integer"):
                    return None
                parts.append(f" * {aentry[0]}")
            else:
                return None
        return "".join(parts)

    def attempt_random_arith(pos):
        first = split.body[pos].addr
        # A Random feeding a trunc through `xor dx, dx` is the
        # conversion's numerator (probe RNDAR Q01), never a word
        # tail: the zeroing opens int_to_real, and a bare `push
        # ax` head is a computed limit already in ax (probe
        # RNDLIM L1), not the tail's push. Both decline here so
        # the conversion (or the computed-limit row) owns them.
        try:
            got = _random_head(split.body, pos, helpers)
        except Exception:
            got = None
        if got is None:
            return "next"
        kind, value, doublings, computed, addend, callee, head_len = got
        if doublings or computed or callee != ("helper", "random_limit"):
            return "next"
        mid = _adv_chain(split.body, pos, head_len)
        if mid is None:
            return "next"
        if mid < len(split.body) and split.body[mid].raw == b"\x31\xd2":
            return "next"
        try:
            tail = random_arith_tail(split.body, mid)
        except Exception:
            tail = None
        if tail is None:
            return "next"
        ops, tail_len = tail
        end = _adv_chain(split.body, mid, tail_len)
        if end is None:
            return "next"
        try:
            sink = random_word_sink(split.body, end)
        except Exception:
            sink = None
        if sink is None or sink[0] != "global":
            return "next"
        base = _main_random_limit_text(kind, value, addend,
                                           computed)
        if base is None:
            return "next"
        tail_text = _main_random_tail_text(ops)
        if tail_text is None:
            return "next"
        entry = var_names.get(sink[1])
        if entry is None or entry[1] not in ("word", "integer"):
            return "next"
        text = f"{entry[0]} := {base}{tail_text}"
        byte_length = head_len + tail_len + sink[3]
        taken = [first]
        cost = len(split.body[pos].raw)
        m = pos + 1
        while cost < byte_length and m < len(split.body):
            taken.append(split.body[m].addr)
            cost += len(split.body[m].raw)
            m += 1
        if cost != byte_length or any(addr in labels
                                       for addr in taken[1:]):
            return "next"
        random_expr_sites[first] = (text, byte_length)
        consumed.update(taken)
        return ("commit", pos + len(taken))

    def attempt_readln(pos):
        first = split.body[pos].addr
        got = readln_call(split.body, pos, helpers)
        if got is None:
            return "next"
        file_off, str_off, maxlen, length = got
        if maxlen != 0xFF or file_off not in text_names \
                or str_off not in string_names:
            return "next"
        taken = [first]
        cost = len(split.body[pos].raw)
        m = pos + 1
        while cost < length and m < len(split.body):
            taken.append(split.body[m].addr)
            cost += len(split.body[m].raw)
            m += 1
        if cost != length or any(addr in labels for addr in taken[1:]):
            return "next"
        readln_sites[first] = (file_off, text_names[file_off],
                               string_names[str_off], length)
        consumed.update(taken)
        return ("commit", pos + len(taken))

    def attempt_trivial(pos):
        first = split.body[pos].addr
        got = trivial_call(split.body, pos, unit_entries, sigs or {},
                           custom=unit_ifaces is not None)
        if got is None:
            return "next"
        name, args, length = got
        if unit_ifaces is not None:
            callee = None
            for ins in split.body[pos:]:
                if ins.far_call is not None:
                    callee = ins.far_call
                    break
            sig = (sigs or {}).get(callee[0], {}).get(callee[1]) \
                if callee is not None else None
            if sig is None:
                entry = unit_ifaces.get(callee) \
                    if callee is not None else None
                if entry is None:
                    return "next"
                _, _, _, argwords, slots = entry
                want_words = sum(2 if arg[0] == "longvar" else 1
                                 for arg in args)
                if argwords != want_words:
                    return "next"
                declared = [s for s in slots
                            if not s.is_link and not s.is_result]
                if len(declared) != len(args) \
                        or any(s.is_var for s in declared):
                    return "next"
                if args and args[0][0] == "longvar":
                    if declared[0].size != 4 \
                            or declared[0].typename != "LongInt":
                        return "next"
                elif declared and declared[0].size > 2:
                    return "next"
        if not args and (
                repeat_bool_end(split.body, pos) is not None
                or repeat_bool_far_end(split.body, pos)
                is not None):
            # A bare call opening a boolean loop exit stays
            # for the repeat pass: consuming it here as a
            # result-discarding statement would break the
            # loop shape. Shape-based, not name-based.
            return "next"
        arg_text = trivial_arg_text(args, var_names)
        if arg_text is None:
            return "next"
        taken = [first]
        cost = len(split.body[pos].raw)
        m = pos + 1
        while cost < length and m < len(split.body):
            taken.append(split.body[m].addr)
            cost += len(split.body[m].raw)
            m += 1
        if cost != length or any(addr in labels for addr in taken[1:]):
            return "next"
        trivial_sites[first] = (name, arg_text, length)
        consumed.update(taken)
        return ("commit", pos + len(taken))

    def attempt_call(pos):
        first = split.body[pos].addr
        ins = split.body[pos]
        if ins.mnemonic != "lcall" or ins.far_call is None:
            return "next"
        seg, off = ins.far_call
        if seg == system_seg or seg not in code_units:
            return "next"
        if code_units[seg][0].startswith("_"):
            # Demoted stock units keep the trivial path:
            # their P-numbered entries name nothing linkable.
            return "next"
        name = (unit_entries.get(seg) or {}).get(off)
        if name is None:
            return "next"
        if repeat_bool_end(split.body, pos) is not None \
                or repeat_bool_far_end(split.body, pos) is not None:
            # Same guard as trivial_sites above: a bare call
            # opening a boolean loop exit belongs to the loop.
            return "next"
        if unit_ifaces is not None:
            entry = unit_ifaces.get((seg, off))
            if entry is not None:
                declared = [s for s in entry[4]
                            if not s.is_link and not s.is_result]
                if declared:
                    # The argument setup was not consumed by a
                    # converter, so a bare `name;` would not
                    # compile against the real header. Keep the
                    # whole shape in BASM.
                    return "next"
        call_sites[first] = (name, len(ins.raw))
        consumed.add(first)
        return ("commit", pos + 1)

    def attempt_readint(pos):
        first = split.body[pos].addr
        got = read_int_call(split.body, pos, helpers)
        if got is None:
            return "next"
        file_off, dest, terminator, length = got
        if file_off not in text_names:
            return "next"
        if dest[0] == "word":
            entry = var_names.get(dest[1])
            if entry is None or entry[1] not in ("word", "integer"):
                return "next"
        elif dest[0] == "long":
            entry = var_names.get(dest[1])
            if entry is None or entry[1] != "longint":
                return "next"
        else:
            return "next"
        taken = [first]
        cost = len(split.body[pos].raw)
        m = pos + 1
        while cost < length and m < len(split.body):
            taken.append(split.body[m].addr)
            cost += len(split.body[m].raw)
            m += 1
        if cost != length or any(addr in labels for addr in taken[1:]):
            return "next"
        readint_sites[first] = (file_off, text_names[file_off],
                                entry[0], terminator, length)
        consumed.update(taken)
        return ("commit", pos + len(taken))

    def attempt_close(pos):
        first = split.body[pos].addr
        got = close_call(split.body, pos, helpers)
        if got is None:
            return "next"
        file_off, length = got
        # Close always names its file; the standard pair stays
        # implicit-only and is never closed in application code.
        if file_off not in text_names \
                or file_off in STANDARD_FILES:
            return "next"
        taken = [first]
        cost = len(split.body[pos].raw)
        m = pos + 1
        while cost < length and m < len(split.body):
            taken.append(split.body[m].addr)
            cost += len(split.body[m].raw)
            m += 1
        if cost != length or any(addr in labels for addr in taken[1:]):
            return "next"
        close_sites[first] = (file_off, text_names[file_off], length)
        consumed.update(taken)
        return ("commit", pos + len(taken))

    def attempt_randomize(pos):
        first = split.body[pos].addr
        length = randomize_call(split.body, pos, helpers)
        if length is None:
            return "next"
        randomize_sites[first] = length
        consumed.add(first)
        return ("commit", pos + 1)

    def attempt_arith(pos):
        first = split.body[pos].addr
        rendered: Optional[Tuple[str, str, int]] = None
        got_long = long_arith_assign(split.body, pos)
        if got_long is not None:
            lo, src, op, arg, is_imm, sext, length = got_long
            entry = var_names.get(lo)
            if entry is not None and entry[1] == "longint":
                if op == "=":
                    rendered = (entry[0], "0", length)
                elif is_imm and arg is not None:
                    rendered = (entry[0],
                                f"{entry[0]} {op} {arg}", length)
                elif not is_imm:
                    ventry = var_names.get(src)
                    if ventry is not None \
                            and ventry[1] == (sext or ""):
                        rendered = (entry[0],
                                    f"{entry[0]} + {ventry[0]}", length)
        if rendered is None:
            got_lconst = long_const_assign(split.body, pos)
            if got_lconst is not None:
                lodst, value, length = got_lconst
                entry = var_names.get(lodst)
                if entry is not None and entry[1] == "longint":
                    # LongInt constant init (probe LCONST in
                    # probes/py/lconst_probe.py): two adjacent C7
                    # stores to a joined pair spell `L := N`. The
                    # carver owns the join (load evidence wins an
                    # overlap); adjacent word inits never name a
                    # longint, so they fall through to word arms.
                    rendered = (entry[0], str(value), length)
        if rendered is None and helpers is not None:
            got_lr = long_random_assign(split.body, pos, helpers)
            if got_lr is not None:
                dst, lim, callee, length = got_lr
                dentry = var_names.get(dst)
                lentry = var_names.get(lim)
                if callee == ("helper", "random_limit") \
                        and dentry is not None \
                        and dentry[1] == "integer" \
                        and lentry is not None \
                        and lentry[1] == "integer":
                    # Signature-wide slot (probe SIGRAND in
                    # probes/py/sigrand_probe.py); only the
                    # helper callee renders - unit and near
                    # callees need signature recovery, so
                    # those shapes stay bytes.
                    rendered = (dentry[0],
                                f"{dentry[0]} + "
                                f"Random({lentry[0]} * 2)", length)
        if rendered is None:
            got_zero = word_zero_assign(split.body, pos)
        if rendered is None:
            got_zero = word_zero_assign(split.body, pos)
            if got_zero is not None:
                dest, length = got_zero
                entry = var_names.get(dest)
                if entry is not None \
                        and entry[1] in ("word", "integer"):
                    rendered = (entry[0], "0", length)
        if rendered is None:
            got_arith = word_arith_assign(split.body, pos)
            if got_arith is not None:
                dest, src, op, arg, is_imm, length = got_arith
                entry = var_names.get(dest)
                sentry = var_names.get(src)
                if entry is not None \
                        and entry[1] in ("word", "integer") \
                        and sentry is not None \
                        and sentry[1] in ("word", "integer"):
                    if is_imm:
                        value = arg
                        if entry[1] == "integer" and value >= 0x8000:
                            value -= 0x10000
                        rendered = (entry[0],
                                    f"{sentry[0]} {op} {value}", length)
                    else:
                        aentry = var_names.get(arg)
                        # Mixed word/integer pairs widen to 32-bit
                        # under TPC (probe ARTOP3); only same-kind
                        # pairs reproduce these bytes.
                        if aentry is not None and aentry[1] in (
                                "word", "integer") \
                                and aentry[1] == sentry[1]:
                            rendered = (entry[0],
                                        f"{sentry[0]} {op} "
                                        f"{aentry[0]}", length)
        if rendered is None:
            got_mul = word_sub_mul_assign(split.body, pos)
            if got_mul is not None:
                word, term_a, term_b, mul_val, length = got_mul
                wentry = var_names.get(word)
                aentry = var_names.get(term_a)
                bentry = var_names.get(term_b)
                if wentry is not None and aentry is not None \
                        and bentry is not None \
                        and all(e[1] in ("word", "integer")
                                for e in (wentry, aentry, bentry)):
                    rendered = (wentry[0],
                                f"{wentry[0]} - ({aentry[0]} - "
                                f"{bentry[0]}) * {mul_val}", length)
        if rendered is None:
            # Multi-op expression stores (probes EXPR/EXPR2 in
            # probes/py/expr_probe.py and expr2_probe.py, plus
            # AC1/SH1 in probes/py/arithchain_probe.py): the
            # shared expr shape where the shorter families do
            # not claim. Single-op forms stay out: word_arith
            # owns the spellable ones, and the rest (like
            # add-imm-1, which TPC spells inc) never come from
            # TPC.
            got_expr = expr_store_assign(split.body, pos)
            if got_expr is not None and len(got_expr[2]) >= 2:
                statement = _expr_text(got_expr, var_names)
                if statement is not None:
                    dest, rhs = statement[2:-1].split(" := ", 1)
                    rendered = (dest, rhs, got_expr[3])
        if rendered is None:
            # Plain accumulator copy (probe WC in
            # probes/py/wordcopy_goto_probe.py, the unit row's
            # shape): longest shapes first, so this shortest
            # pair runs last.
            got_copy = word_copy(split.body, pos)
            if got_copy is not None:
                dst, src, length = got_copy
                dentry = var_names.get(dst)
                sentry = var_names.get(src)
                if dentry is not None \
                        and dentry[1] in ("word", "integer") \
                        and sentry is not None \
                        and sentry[1] in ("word", "integer"):
                    rendered = (dentry[0], sentry[0], length)
        if rendered is None:
            # Byte and LongInt copies (probe WC2): same
            # raw-copy reading at the other widths.
            for copier, kinds in (
                    (byte_copy, ("byte", "shortint")),
                    (dword_copy, ("longint",))):
                hit = copier(split.body, pos)
                if hit is None:
                    continue
                dst, src, length = hit
                dentry = var_names.get(dst)
                sentry = var_names.get(src)
                if dentry is not None \
                        and dentry[1] in kinds \
                        and sentry is not None \
                        and sentry[1] in kinds:
                    rendered = (dentry[0], sentry[0], length)
                    break
        if rendered is None:
            return "next"
        _, _, length = rendered
        taken = [first]
        cost = len(split.body[pos].raw)
        m = pos + 1
        while cost < length and m < len(split.body):
            taken.append(split.body[m].addr)
            cost += len(split.body[m].raw)
            m += 1
        if cost != length or any(addr in labels for addr in taken[1:]):
            return "next"
        arith_sites[first] = rendered
        consumed.update(taken)
        return ("commit", pos + len(taken))

    def attempt_byte(pos):
        first = split.body[pos].addr
        rendered: Optional[Tuple[str, str, int]] = None
        bhit = byte_const_assign(split.body[pos])
        if bhit is not None:
            entry = var_names.get(bhit[0])
            if entry is not None \
                    and entry[1] in ("byte", "shortint"):
                rendered = (entry[0], str(bhit[1]), 5)
            elif entry is not None and entry[1] == "string" \
                    and bhit[1] == 0:
                # Empty-string assignment zeroes the length
                # byte (probe SC1 in
                # probes/py/emptystr_probe.py; the unit row
                # already folds it).
                rendered = (entry[0], "''", 5)
        if rendered is None:
            bs = byte_self_arith(split.body, pos)
            if bs is not None:
                off, oper, arg, blen = bs
                entry = var_names.get(off)
                if entry is not None \
                    and entry[1] in ("byte", "shortint"):
                    source = (entry[0] if entry[1] == "shortint"
                              else f"ShortInt({entry[0]})")
                    rendered = (entry[0],
                                f"{source} {oper} {arg}", blen)
        if rendered is None:
            bw = byte_add_word(split.body, pos)
            if bw is not None:
                soff, woff, boff, blen = bw
                entry = var_names.get(woff)
                stored = var_names.get(soff)
                bentry = var_names.get(boff)
                if entry is not None \
                        and entry[1] in ("word", "integer") \
                        and stored is not None \
                        and stored[1] in ("word", "integer") \
                        and bentry is not None \
                        and bentry[1] in ("byte", "shortint"):
                    source = bentry[0] if bentry[1] == "shortint" \
                        else f"ShortInt({bentry[0]})"
                    rendered = (stored[0],
                                f"{entry[0]} + {source}", blen)
        if rendered is None:
            return "next"
        _, _, length = rendered
        taken = [first]
        cost = len(split.body[pos].raw)
        m = pos + 1
        while cost < length and m < len(split.body):
            taken.append(split.body[m].addr)
            cost += len(split.body[m].raw)
            m += 1
        if cost != length or any(addr in labels for addr in taken[1:]):
            return "next"
        arith_sites[first] = rendered
        consumed.update(taken)
        return ("commit", pos + len(taken))

    # Simple per-position scans as rows, in current scan order.
    # The or/if/goto/strassign arbitration and the repeat pass
    # stay explicit below: they need the global candidate
    # picture, which no row can see.
    rows = []
    if helpers is not None and var_names is not None:
        rows.append(("random", attempt_random))
        rows.append(("random_arith", attempt_random_arith))
    if helpers is not None and var_names is not None:
        text_names = {off: name for off, (name, kind)
                      in var_names.items() if kind == "text"}
        string_names = {off: name for off, (name, kind)
                        in var_names.items() if kind == "string"}
        rows.append(("readln", attempt_readln))
    if unit_entries is not None and var_names is not None:
        rows.append(("trivial", attempt_trivial))
    if unit_entries is not None and var_names is not None \
            and code_units is not None:
        rows.append(("call", attempt_call))
    if helpers is not None and var_names is not None:
        text_names = {off: name for off, (name, kind)
                      in var_names.items() if kind == "text"}
        rows.extend([("readint", attempt_readint),
                     ("close", attempt_close),
                     ("randomize", attempt_randomize)])
    if var_names is not None:
        rows.append(("arith", attempt_arith))
    if var_names is not None:
        rows.append(("byte", attempt_byte))
    _drive_scan(len(split.body), rows,
                skip=lambda pos: split.body[pos].addr in consumed)
    # Then-only numeric ifs (see num_cond): headers with a join past
    # the header, rendered `if A rel B then` with the body running
    # to the join. Jumps never leave a body (no else, break, or
    # goto out), labels inside are joined only from within, and a
    # nested header reaching past its outer stays BASM while the
    # inner still converts - sequential composition needs nothing
    # more, since bodies mix assembly and Pascal statements freely.
    # The `if` line carries the join as a ref so the splitter never
    # cuts its begin/end apart (see _split_statements).
    if_sites: Dict[int, Tuple[str, int, int]] = {}
    # Goto dispatch sites (`if S = 'lit' then goto END`,
    # probe GOTOP in probes/py/goto_probe.py): the
    # jne-over-jmp far lowering consumes its header plus
    # the jmp, the target is the body end, and the last
    # group carries the Pascal label every goto references.
    goto_sites: Dict[int, Tuple[str, int, int]] = {}
    goto_line_idx: Dict[int, int] = {}
    goto_taken: Dict[int, List[Insn]] = {}
    # Committed forward numeric gotos, their taken insns, and
    # (at emission) their items indexes for the unplaced-target
    # revert below.
    num_goto_sites: Dict[int, Tuple[str, int, int]] = {}
    num_goto_taken: Dict[int, List[Insn]] = {}
    num_goto_idx: Dict[int, int] = {}
    # Body string assignment (`S := 'lit'`, probe WLBODY): the
    # 19-byte bounded-copy shape.
    # The statement carries no label references, so the splitter
    # only re-cuts on its metric. (Body WriteLn/Write shapes use
    # the same recognizers, but their pooled literals overflow
    # the 64KB code segment - see docs/analysis-log.md; only the
    # single assignment fits the remaining budget.)
    strassign_sites: Dict[int, Tuple[str, str, int]] = {}
    # Converted string-compare sites and the records they name (the
    # cond_drops out-param): site address -> literal offsets.
    cond_lit: Dict[int, List[int]] = {}
    # If/else mid-blocks (see consider_else): else-start address ->
    # (header address, trailing skip length, join). The header
    # rides the shared candidates/if_sites path with the join
    # as its target, so arbitration, consumption, and emission
    # treat both arms as one structured if; only the mid-block
    # line is new.
    else_mids: Dict[int, Tuple[int, int, int]] = {}
    if var_names is not None:
        addr_index = {ins.addr: n for n, ins in enumerate(split.body)}
        addr_set = set(addr_index)
        body_end = split.body[-1].end if split.body else 0
        jumpers: Dict[int, List[int]] = {}
        for ins in split.body:
            if ins.branch_target is not None and ins.mnemonic != "call":
                jumpers.setdefault(ins.branch_target, []).append(ins.addr)
        candidates: Dict[int, Tuple[str, int, int, int, int]] = {}
        # If/else side table (see consider_else): header address ->
        # (else start, trailing-skip address, trailing length).
        else_info: Dict[int, Tuple[int, int, int]] = {}
        goto_candidates: Dict[int, Tuple[str, int, int]] = {}
        # Forward numeric `if C then goto L` heads (see
        # goto_cond with forward=True): (condition, target,
        # byte length, insn count). Backward shapes are all
        # claimed far-repeat exits, so only forward runs here.
        num_goto_candidates: Dict[int, Tuple[str, int, int, int]] = {}

        def consider_with(n: int, cond: str, target: int, length: int,
                          nhdr: int, label_view) -> None:
            """consider() against a narrowed label set (see the
            or-of-ands string arm: its rung edges are internal)."""
            first = split.body[n].addr
            scoped = check_then_body(split.body, n, nhdr, target,
                                     body_end, addr_index, label_view,
                                     jumpers, exit_ok=True)
            if scoped is None:
                return
            fall_idx, stop_idx = scoped
            taken = [split.body[k].addr for k in range(n, n + nhdr)]
            cost = sum(len(split.body[k].raw) for k in range(n, n + nhdr))
            if cost != length or any(addr in consumed for addr in taken):
                return
            candidates[first] = (cond, target, length, fall_idx, stop_idx)

        def consider(n: int, cond: str, target: int, length: int,
                     nhdr: int) -> None:
            """Validate an if-header at `split.body[n]`; record or skip.

            Shared by numeric and string conditions; the body
            rules live in check_then_body (shared with the unit
            conds branches). Anything else stays BASM, exactly
            as before.
            """
            first = split.body[n].addr
            if first in (goto_skip or ()):
                # Dissolved on split retry (see the head line's
                # site and _BlockedByFarGoto).
                return
            scoped = check_then_body(split.body, n, nhdr, target,
                                     body_end, addr_index, labels,
                                     jumpers, exit_ok=True)
            if scoped is None:
                return
            fall_idx, stop_idx = scoped
            taken = [split.body[k].addr for k in range(n, n + nhdr)]
            cost = sum(len(split.body[k].raw) for k in range(n, n + nhdr))
            if cost != length:
                return
            if any(addr in consumed for addr in taken):
                return
            candidates[first] = (cond, target, length, fall_idx, stop_idx)

        def consider_else(n: int, cond: str, else_start: int,
                           length: int, nhdr: int) -> None:
            """Validate a far if/else at `split.body[n]`; record or skip.

            The header transfer names the ELSE start (probes
            IE4/IE5 in probes/py/ifelse_probe.py for the far
            je-over form, IE6/IE7 for near short-head and
            cbw-fed forms); the trailing skip over the else
            is the distinguisher from then-only lowerings,
            which own all transferless joins. Records into
            the shared candidates with the join as target
            plus the else_mids side table (see the accept
            loop).
            """
            first = split.body[n].addr
            if first in (goto_skip or ()):
                # Dissolved on split retry (see the head line's
                # site and _BlockedByFarGoto).
                return
            scoped = check_then_else_body(
                split.body, n, nhdr, else_start, body_end,
                addr_index, labels, jumpers, exit_ok=True)
            if scoped is None:
                return
            fall_idx, trail_idx, _, stop_idx = scoped
            join = split.body[trail_idx].branch_target
            taken = [split.body[k].addr for k in range(n, n + nhdr)]
            cost = sum(len(split.body[k].raw) for k in range(n, n + nhdr))
            if cost != length:
                return
            trailing = split.body[trail_idx].addr
            if any(addr in consumed for addr in taken + [trailing]):
                return
            candidates[first] = (cond, join, length, fall_idx, stop_idx)
            else_info[first] = (
                else_start, trailing,
                len(split.body[trail_idx].raw))

        for n in range(len(split.body)):
            first = split.body[n].addr
            if first in consumed:
                continue
            if helpers is not None:
                # An or-of-ands over string guards (probes SOA1/SOA2
                # in probes/py/strorand_probe.py), numeric legs
                # (probe SOA3) and byte-computed legs (probes
                # OR4-OR9/OR10) admitted too: one header over
                # the whole run, like the pre-entry chunk row.
                agot = or_ands_chain(split.body, n, helpers)
                if agot is not None and all(
                        kind in ("str", "num", "arith")
                        for run in agot[0]
                        for kind, _, _, _ in run) \
                        and any(len(run) > 1 for run in agot[0]):
                    # (single-guard disjuncts are or_chain's below)
                    disjuncts_a, body_a, end_a, length_a = agot
                    parts_a: List[str] = []
                    lits_a: List[int] = []
                    for run in disjuncts_a:
                        terms: List[str] = []
                        for kind_a, got_s, role, _ in run:
                            if kind_a == "arith":
                                # Byte-computed legs read through
                                # the shared guard text (probes
                                # OR4-OR9 in
                                # probes/py/vn_orofands_probe.py).
                                text_a = _arith_guard_text(
                                    got_s, role, var_names or {}, "")
                                if text_a is None:
                                    terms = []
                                    break
                                terms.append(f"({text_a})")
                                continue
                            if kind_a == "num":
                                # The shared role reading
                                # (or_ands_text's num arm): a
                                # taken-recorded leg converts
                                # to its skip spelling first.
                                (form_a, a_a, b_a, imm_a,
                                 width_a, jcc_a, tgt_a,
                                 glen_a) = got_s
                                if role == "true":
                                    skip_a = _TAKEN_TO_SKIP.get(
                                        jcc_a)
                                    if skip_a is None:
                                        terms = []
                                        break
                                    text_n = if_cond_text(
                                        (form_a, a_a, b_a, imm_a,
                                         width_a, skip_a, tgt_a,
                                         glen_a), var_names)
                                else:
                                    text_n = if_cond_text(
                                        got_s, var_names)
                                if text_n is None:
                                    terms = []
                                    break
                                terms.append(f"({text_n})")
                                continue
                            var_off, literal, _t, _l, skip = got_s
                            entry = (var_names or {}).get(var_off)
                            text = (literals or {}).get(literal)
                            if entry is None or entry[1] != "string" \
                                    or not text \
                                    or literal in (hoisted or set()):
                                terms = []
                                break
                            rel = "=" if (role == "true") \
                                == (skip == "<>") else "<>"
                            terms.append(f"({entry[0]} {rel} "
                                         f"{_pas_string_literal(text)})")
                            lits_a.append(literal)
                        if not terms:
                            parts_a = []
                            break
                        parts_a.append("(" + " and ".join(terms) + ")"
                                       if len(terms) > 1 else terms[0])
                    if parts_a:
                        from .unit_reconstruct import _fold_call
                        folded = _fold_call("  if ", parts_a, " then",
                                            " or")
                        cost, m = 0, n
                        while cost < length_a and m < len(split.body):
                            cost += len(split.body[m].raw)
                            m += 1
                        header_addrs = {split.body[k].addr
                                        for k in range(n, m)}
                        # The head may be any jump's target (it opens
                        # the statement); every other header address
                        # only takes the run's own rung edges.
                        inner_only = all(
                            split.body[n].addr <= origin
                            < split.body[m].addr
                            for addr in header_addrs
                            if addr != split.body[n].addr
                            for origin in jumpers.get(addr, []))
                        if cost == length_a and split.body[m].addr == body_a \
                                and inner_only \
                                and not any(len(line) > 127
                                            for line in folded):
                            # The run's own rung edges land inside it
                            # (each disjunct's false exit is the next
                            # disjunct's head) and on the body start;
                            # they are the compiler's, so only outside
                            # jumpers count for the header labels.
                            outside = {addr for addr in labels
                                       if addr not in header_addrs
                                       and addr != body_a}
                            consider_with(n, " or ".join(parts_a), end_a,
                                          length_a, m - n, outside)
                            if first in candidates:
                                or_folds[first] = folded
                                cond_lit[first] = lits_a
                                consumed.update(split.body[k].addr
                                                for k in range(n, m))
                                or_taken[first] = [split.body[k].addr
                                                   for k in range(n, m)]
                                continue
                ogot = or_chain(split.body, n, helpers)
                if ogot is not None:
                    disjuncts, head, target, length = ogot
                    parts = []
                    for var_off, literal in disjuncts:
                        entry = (var_names or {}).get(var_off)
                        text = (literals or {}).get(literal)
                        if entry is None or entry[1] != "string" \
                                or not text \
                                or literal in (hoisted or set()):
                            break
                        parts.append(f"({entry[0]} = "
                                     f"{_pas_string_literal(text)})")
                    else:
                        # Folded headers stay atomic through the
                        # splitter on the first line's forward ref
                        # (the ranges mechanism); continuations cost
                        # plain lines, so only the head carries the
                        # statement. Over-capable single items fail
                        # the whole chain back to single ifs.
                        from .unit_reconstruct import _fold_call
                        folded = _fold_call("  if ", parts, " then",
                                            " or")
                        if not any(len(line) > 127 for line in folded):
                            cost, m = 0, n
                            while cost < length and m < len(split.body):
                                cost += len(split.body[m].raw)
                                m += 1
                            if cost == length:
                                consider(n, " or ".join(parts), target,
                                         length, m - n)
                                if first in candidates:
                                    or_folds[first] = folded
                                    cond_lit[first] = [literal
                                                       for _, literal
                                                       in disjuncts]
                                    consumed.update(
                                        split.body[k].addr
                                        for k in range(n, m))
                                    or_taken[first] = [
                                        split.body[k].addr
                                        for k in range(n, m)]
                                    continue
            # The hi:lo LongInt shapes run first: their
            # opening `cmp hi ; jcc` pair also matches the
            # short mem form, which would otherwise strand
            # the idiom (probes LT0/LT200/GT199F in
            # probes/py/longcmp_probe.py).
            got = long_cond(split.body, n)
            if got is None:
                got = num_cond(split.body, n)
            if got is None:
                # Byte-fed register headers ride the same
                # consider() path as numeric ifs (see
                # bytefed_cond); the shared text rules and the
                # body/join validation decide per site.
                try:
                    got = bytefed_cond(split.body, n)
                except Exception:
                    got = None
            if got is None:
                # A computed add/sub/mul compare with a skip to
                # a near then-block (probes MULIF/SUBFAR/ADDAND/
                # ADDSKIP in probes/py/arith_probe.py): then-only,
                # like the numeric ifs. A nested leg sharing its
                # outer join fuses into an and-chain later (see
                # _fuse_and_ifs), which carries the metric, so
                # splits never move.
                try:
                    agot = arith_test(split.body, n)
                except Exception:
                    agot = None
                if agot is not None:
                    acond = arith_cond_text(agot, var_names, "")
                    if acond is not None:
                        _, _, _, _, _, atarget, alength = agot
                        consider(n, acond, atarget, alength, 4)
                        continue
                if helpers is None:
                    continue
                sgot = str_eq_cmp(split.body, n, helpers)
                if sgot is None:
                    continue
                svar, slit, starget, slen, scond = sgot
                sentry = var_names.get(svar)
                if sentry is None or sentry[1] != "string":
                    continue
                text = (literals or {}).get(slit)
                if not text or slit in (hoisted or set()):
                    continue
                sn = 8
                cond_lit[first] = [slit]
                # A cross-unit compare call (probe STREQIF in
                # probes/py/streq_if_probe.py) is TPC's own implicit
                # string-equality call, so the structured paths -
                # which need a convertible disposition for the tail -
                # decline it, and the dispatch-goto form, valid but
                # over the Error 124 span on the observed sites,
                # stays out. Its probe-proven lowering keeps the
                # compare as the if condition and hands the whole
                # tail to the body: the condition regenerates, the
                # tail's bytes render as the body, byte for byte.
                # The join must follow the conditional jump
                # contiguously and no tail branch may leave before
                # it (a branch out would cross the block).
                raw_call = split.body[n + sn - 2] \
                    if n + sn - 2 < len(split.body) else None
                if raw_call is not None \
                        and raw_call.far_call is not None \
                        and system_seg is not None \
                        and raw_call.far_call[0] == system_seg:
                    jcc = split.body[n + sn - 1]
                    tail_end = None
                    for k in range(n + sn, len(split.body)):
                        if split.body[k].addr == starget:
                            tail_end = k
                            break
                    ok = (starget > jcc.end and tail_end is not None
                          and tail_end > n + sn
                          and split.body[tail_end - 1].end == starget)
                    if ok:
                        for k in range(n + sn, tail_end):
                            b = split.body[k].branch_target
                            if b is not None \
                                    and not split.body[k].reloc \
                                    and b < starget:
                                ok = False
                                break
                    if ok:
                        tail = split.body[n + sn] \
                            if n + sn < len(split.body) else None
                        if tail is not None and tail.mnemonic == "jmp" \
                                and tail.raw[:1] == b"\xe9" \
                                and len(tail.raw) == 3 \
                                and not tail.reloc \
                                and tail.branch_target == body_end \
                                and starget == tail.end:
                            # A body-end transfer (probes GOTOP in
                            # probes/py/goto_probe.py and XG1/XG2 in
                            # probes/py/exitgoto_probe.py): `if S =
                            # 'lit' then Exit`, not the cross-unit
                            # tail form - the dispatch-goto checks
                            # below own it.
                            ok = False
                    if ok and scond == "<>":
                        # A far affirmative string if (vision
                        # vision_strfar.md; probe FARSTR in
                        # probes/py/strfar_probe.py pins `je +3 ;
                        # jmp` taken-first threading): the transfer
                        # names the JOIN of a then-body, so the
                        # source reads `if S = 'lit'`, not the
                        # `<>` tail form below. The 122 floor
                        # mirrors the unit flip (gap probes
                        # G117/G122); nearer joins stay
                        # transferless. Weak: anything failing
                        # falls through to the tail form.
                        invert: Optional[Tuple[str, int, int]] = None
                        tail = split.body[n + sn] \
                            if n + sn < len(split.body) else None
                        if tail is not None \
                                and tail.mnemonic == "jmp" \
                                and tail.raw[:1] == b"\xe9" \
                                and len(tail.raw) == 3 \
                                and not tail.reloc \
                                and tail.branch_target is not None \
                                and tail.branch_target - tail.addr > 122 \
                                and starget == tail.end:
                            join = tail.branch_target
                            scoped = check_then_body(
                                split.body, n, sn + 1, join, body_end,
                                addr_index, labels, jumpers, exit_ok=True)
                            if scoped is not None:
                                taken = [split.body[k].addr
                                         for k in range(n, n + sn + 1)]
                                if not any(addr in consumed
                                           for addr in taken) \
                                        and not any(addr in labels
                                                    for addr in taken[1:]):
                                    crossed = any(
                                        s < first < t < join
                                        for s, (_, t, _)
                                        in if_sites.items())
                                    crossed = crossed or any(
                                        s < first < t < join
                                        for s, (_, t, _, _, _)
                                        in candidates.items())
                                    if not crossed:
                                        invert = (
                                            f"{sentry[0]} = "
                                            f"{_pas_string_literal(text)}",
                                            join,
                                            slen + len(tail.raw))
                        if invert is not None:
                            if_sites[first] = invert
                            consumed.update(
                                split.body[k].addr
                                for k in range(n, n + sn + 1))
                            continue
                    if ok:
                        if_sites[first] = (
                            f"{sentry[0]} {scond} "
                            f"{_pas_string_literal(text)}",
                            starget, slen)
                        consumed.update(split.body[k].addr
                                        for k in range(n, n + sn))
                        continue
                if scond == "<>":
                    # je-over-jmp FAR lowering (probe GOTOP2
                    # in probes/py/gotop2_probe.py):
                    # `je MID ; jmp FAR` is
                    # `if S <> 'lit' then goto FAR` - the
                    # mirror of GOTOP's jne-over-jmp below.
                    # The target must name a live label (its
                    # Pascal definition rides the num-goto
                    # target block); near joins stay on the
                    # COND3 if-fold below.
                    nxt = split.body[n + 8] \
                        if n + 8 < len(split.body) else None
                    if nxt is not None and nxt.mnemonic == "jmp" \
                            and nxt.raw[:1] == b"\xe9" \
                            and len(nxt.raw) == 3 \
                            and not nxt.reloc \
                            and nxt.branch_target is not None \
                            and nxt.branch_target > nxt.addr \
                            and abs(nxt.branch_target - nxt.end) > 127 \
                            and nxt.branch_target in labels \
                            and starget == nxt.end:
                        # COND3's if-fold below would claim this
                        # shape as `if = ...` (taken-meaning
                        # kept); the header wins ties as before,
                        # goto only on its decline.
                        consider(n, f"{sentry[0]} = "
                                    f"{_pas_string_literal(text)}",
                                 nxt.branch_target,
                                 slen + len(nxt.raw), 9)
                        if first not in candidates:
                            goto_candidates[first] = (
                                f"{sentry[0]} <> "
                                f"{_pas_string_literal(text)}",
                                nxt.branch_target,
                                slen + len(nxt.raw))
                        continue
                    # je-over-jmp far lowering (taken-meaning kept):
                    # `je MID; jmp JOIN` tests equality into the
                    # body, mirroring num_cond's over form (probe
                    # COND3). jne-over (`if = then goto End`) needs
                    # goto support and stays bytes.
                    nxt = split.body[n + 8] \
                        if n + 8 < len(split.body) else None
                    if nxt is not None and nxt.mnemonic == "jmp" \
                            and nxt.raw[:1] == b"\xe9" \
                            and len(nxt.raw) == 3 and not nxt.reloc \
                            and nxt.branch_target is not None \
                            and nxt.branch_target > nxt.addr \
                            and starget == nxt.end:
                        starget = nxt.branch_target
                        slen += len(nxt.raw)
                        scond = "="
                        sn = 9
                if scond == "=":
                    # jne-over-jmp far lowering (probe
                    # GOTOP): `jne JOIN; jmp END` is
                    # `if S = 'lit' then goto END` - the
                    # jne jumps exactly over the jmp, whose
                    # target labels the body end. Only the
                    # body-end target converts: a mid-body
                    # goto label has no emission position
                    # yet, so those stay bytes.
                    gnx = split.body[n + 8] \
                        if n + 8 < len(split.body) else None
                    if (gnx is not None and gnx.mnemonic == "jmp"
                            and gnx.raw[:1] == b"\xe9"
                            and len(gnx.raw) == 3
                            and not gnx.reloc
                            and gnx.branch_target is not None
                            and gnx.branch_target == body_end
                            and starget == gnx.end):
                        goto_candidates[first] = (
                            f"{sentry[0]} = "
                            f"{_pas_string_literal(text)}",
                            gnx.branch_target,
                            slen + len(gnx.raw))
                        continue
                consider(n, f"{sentry[0]} {scond} "
                         f"{_pas_string_literal(text)}",
                         starget, slen, sn)
                continue
            form, a, b, is_imm, width, jcc, target, length = got
            # The je-over far form (probe COND1 in
            # probes/py/cond1_probe.py) heads three
            # instructions (cmp, je, transfer).
            if jcc == "je-over":
                nhdr = 3
            elif form == "long":
                # Long headers span 3, 5, or 7
                # instructions (mov/or rows, short joins,
                # far twin-transfer joins): the byte length
                # names the prefix.
                nhdr = 0
                cost = 0
                while n + nhdr < len(split.body) \
                        and cost < length:
                    cost += len(split.body[n + nhdr].raw)
                    nhdr += 1
                if cost != length:
                    continue
            else:
                nhdr = 2 if form == "mem" \
                    else 4 if form in ("breg", "bregz") else 3
            if n + nhdr > len(split.body):
                continue
            cond = if_cond_text(got, var_names)
            if cond is None:
                continue
            consider(n, cond, target, length, nhdr)
            if first not in candidates:
                # Then-only declined: the transfer may name an
                # ELSE start instead (the trailing skip
                # decides; see consider_else). Goto shapes
                # decline inside (their then-block is empty).
                consider_else(n, cond, target, length, nhdr)
            try:
                ngo = goto_cond(split.body, n, forward=True)
            except Exception:
                ngo = None
            if ngo is not None and helpers is not None \
                    and var_names is not None:
                # Forward numeric `if C then goto L` (probes
                # WG/ORG70): same consider() honesty -
                # untouched header bytes, no labels inside.
                # Far-repeat exits all jump backward, so no
                # ordering against repeats is needed; the
                # consumed transfer must still not fit a short
                # jump (see the units rule).
                form, a, b, is_imm, width, jcc, target, length = ngo
                nhdr = 5 if form in ("breg", "bregz") \
                    else (3 if form == "mem" else 4)
                if n + nhdr <= len(split.body):
                    cond = if_cond_text(ngo, var_names)
                    taken = [split.body[k].addr
                             for k in range(n, n + nhdr)]
                    cost = sum(len(split.body[k].raw)
                               for k in range(n, n + nhdr))
                    disp = target - split.body[n + nhdr - 1].end
                    if cond is not None and target in addr_set \
                            and target > first and cost == length \
                            and abs(disp) > 127 \
                            and not any(addr in consumed
                                        for addr in taken) \
                            and not any(addr in labels
                                        for addr in taken[1:]):
                        num_goto_candidates[first] = (
                            cond, target, length, nhdr)
        # An if reaching past its outer would cross begin/end
        # blocks, so the outer stays BASM; the inner still stands
        # alone. Only accepted headers are consumed.
        accepted = dict(candidates)
        while True:
            drop = None
            for first, (_, target, _, fall_idx, stop_idx) in \
                    accepted.items():
                for m in range(fall_idx, stop_idx):
                    inner = split.body[m].addr
                    if inner in accepted and inner != first \
                            and accepted[inner][1] > target:
                        drop = first
                        break
                if drop is not None:
                    break
            if drop is None:
                break
            del accepted[drop]
            if drop in or_taken:
                consumed.difference_update(or_taken[drop])
                del or_taken[drop]
                del or_folds[drop]
        for first, (cond, target, length, fall_idx, _) in accepted.items():
            if_sites[first] = (cond, target, length)
            n = addr_index[first]
            consumed.update(split.body[k].addr for k in
                            range(n, fall_idx))
            if first in else_info:
                # The trailing skip folds with the header; its
                # bytes ride the mid-block line (see the
                # emission loop).
                else_start, trailing, trailing_len = else_info[first]
                consumed.add(trailing)
                else_mids[else_start] = (first, trailing_len, target)
        # Goto dispatch headers commit after the if
        # headers: a header overlapping any consumed
        # address (an accepted if header, an earlier
        # goto, or a repeat end) stays bytes. The goto
        # consumes its nine instructions - the string
        # compare header plus the jmp - and the body
        # end label carries the target (see the body
        # tail emission), so every goto edge stays
        # inside the last group.
        for first, (cond, target, length) in \
                goto_candidates.items():
            if first in (goto_skip or ()):
                continue
            n = addr_index[first]
            if n + 9 > len(split.body):
                continue
            taken = [split.body[k].addr
                     for k in range(n, n + 9)]
            if (any(addr in consumed for addr in taken)
                    or any(addr in labels
                           for addr in taken[1:])):
                continue
            goto_sites[first] = (cond, target, length)
            goto_taken[first] = [split.body[k]
                                  for k in range(n, n + 9)]
            consumed.update(taken)
        # Forward numeric goto-ifs commit with the dispatch
        # gotos (no repeat interplay: far exits jump back).
        for first, (cond, target, length, nhdr) in \
                num_goto_candidates.items():
            if first in (goto_skip or ()):
                continue
            n = addr_index[first]
            if n + nhdr > len(split.body):
                continue
            taken = [split.body[k].addr for k in range(n, n + nhdr)]
            if (any(addr in consumed for addr in taken)
                    or any(addr in labels for addr in taken[1:])):
                continue
            num_goto_sites[first] = (cond, target, length)
            num_goto_taken[first] = [split.body[k]
                                     for k in range(n, n + nhdr)]
            consumed.update(taken)
        # Body string assignment commits after the
        # control-flow headers: a shape overlapping any
        # consumed address (an if/goto header, a repeat end)
        # stays bytes, as does one with a label inside (a
        # jump into the middle would lose its target), an
        # unnamed variable, or a missing or hoisted literal.
        string_names = {off: name for off, (name, kind)
                        in (var_names or {}).items()
                        if kind == "string"}
        for n in range(len(split.body)):
            first = split.body[n].addr
            if first in consumed:
                continue
            got = str_const_assign(split.body, n, helpers or {})
            if got is None or n + 9 > len(split.body):
                continue
            var_off, literal, maxlen, length = got
            if maxlen != 0xFF and (string_caps or {}).get(var_off) \
                    != maxlen:
                # Only capacity-evidenced sized destinations
                # convert (see sweep_string_capacities, probes
                # PP1-PP3 in probes/py/poolplace_probe.py):
                # anything else is a sized destination without
                # a model or an Insert through another core
                # (probe MAXLEN) - either way not `S := 'lit'`,
                # so the site stays BASM.
                continue
            taken = [split.body[k].addr for k in range(n, n + 9)]
            cost = sum(len(split.body[k].raw) for k in range(n, n + 9))
            if cost != length \
                    or any(addr in consumed for addr in taken) \
                    or any(addr in labels for addr in taken[1:]):
                continue
            if var_off not in string_names \
                    or literal not in (literals or {}) \
                    or literal in (hoisted or set()):
                continue
            strassign_sites[first] = (
                string_names[var_off],
                _pas_string_literal(literals[literal]),
                length)
            consumed.update(taken)
        # Table-destined literal assigns (`Tab[I].F := 'lit'`):
        # the lit arm plus a scaled table-dest arm through the
        # shared matcher, rendered against the carved record
        # layout with maxlen == field capacity (probes PP1-PP3
        # in probes/py/poolplace_probe.py; the unit row mirrors
        # this through _table_source_text). Only global
        # counters resolve here; the main block has no frame.
        for n in range(len(split.body)):
            first = split.body[n].addr
            if first in consumed:
                continue
            try:
                hit = lea_str_assign(split.body, n, helpers or {})
            except Exception:
                hit = None
            if hit is None:
                continue
            src_kind, src, dst_kind, dst, maxlen, length = hit
            if src_kind != "lit" or dst_kind != "table":
                continue
            _, space, ident, adjust, factor, base = dst
            if space != "global" or adjust:
                continue
            counter = (var_names or {}).get(ident)
            if counter is None \
                    or counter[1] not in ("byte", "word", "integer",
                                          "shortint"):
                continue
            index_text = counter[0]
            if counter[1] == "shortint":
                # An explicitly unsigned read over a signed-byte
                # counter (probe PP4 in
                # probes/py/poolplace_probe.py): Byte()
                # reproduces the game's `xor ah, ah` widening
                # where a bare ShortInt index would emit `cbw`.
                index_text = f"Byte({counter[0]})"
            dest = None
            for rec_base, layout in (record_layouts or {}).items():
                _, stride, fields = layout
                if stride != factor:
                    continue
                stem = (var_names or {}).get(rec_base, (None,))[0]
                if stem is None \
                        or not stem.split("[", 1)[0].endswith(
                            f"G{rec_base:04X}"):
                    continue
                stem = stem.split("[", 1)[0]
                for off, kind, cap in fields:
                    if kind != "string" or cap != maxlen:
                        continue
                    if base == rec_base + off - stride \
                            and getattr(layout, "lo", 0) == 1:
                        dest = f"{stem}[{index_text}].F{off:04X}"
                    elif base == rec_base + off \
                            and getattr(layout, "lo", 0) == 0:
                        dest = f"{stem}[{index_text}].F{off:04X}"
            if dest is None:
                continue
            stop, total = n, 0
            while stop < len(split.body) and total < length:
                total += len(split.body[stop].raw)
                stop += 1
            if total != length:
                continue
            taken = [split.body[k].addr for k in range(n, stop)]
            if any(addr in consumed for addr in taken) \
                    or any(addr in labels for addr in taken[1:]):
                continue
            if src not in (literals or {}) \
                    or src in (hoisted or set()):
                continue
            strassign_sites[first] = (
                dest, _pas_string_literal(literals[src]), length)
            consumed.update(taken)
    # Repeat loops (see repeat_bool_end/repeat_cond_end): a body run
    # from a loop top to an exit test that jumps back. R2 tests a
    # numeric condition past the back-jump (`cmp; jcc exit; jmp
    # top`, exit taken-meaning kept: `jne` exits on not-equal, so
    # `until A <> B`); R1 tests a boolean call inline (`call
    # KeyPressed; or al, al; je`-back, so `until KeyPressed`).
    # Tops take no bytes (pure markers, coexisting with any site
    # there, `repeat` emitting first); end shapes consume their
    # instructions. A loop covering most of the body stays BASM:
    # its range would pin the split and fail Error 124. Bodies
    # obey the if rules (no jumps out but to the body's own end,
    # labels joined only from within, consumed origins ignored
    # as invisible); strictly interleaved blocks keep the later
    # starter. The `repeat` line carries the end position as a
    # ref (with a def on the `until` line) so the splitter never
    # cuts the pairing apart.
    repeat_tops: Dict[int, int] = {}
    repeat_ends: Dict[int, Tuple[str, int]] = {}
    if var_names is not None:
        body_span = (split.body[-1].end - split.body[0].addr) \
            if split.body else 0
        accepted_rep: List[Tuple[int, int, int]] = []
        for n in range(len(split.body)):
            first = split.body[n].addr
            if first in consumed:
                continue
            cond = None
            top = until = -1
            endlen = 0
            end = repeat_cond_end(split.body, n)
            if end is not None:
                _, _, _, _, _, top, exit, endlen = end
                if exit != body_end and exit not in addr_set:
                    continue
                if top not in addr_set:
                    continue
                # A repeat ending at the body end is the main
                # loop: spanning the whole body is its nature,
                # so the quarter-span cap exempts it (the
                # no-leaving/labels/clash sanity below still
                # guards; probes RPFAR6/RPFARSI6 in
                # probes/py/repfar_probe.py pin the shape).
                if exit != body_end \
                        and exit - top > body_span // 4:
                    continue
                cond = repeat_exit_text(end, var_names or {})
                if cond is None:
                    continue
                until = first
            else:
                end = repeat_bool_end(split.body, n)
                if end is None:
                    continue
                seg, off, top, endlen, bjcc = end
                if top not in addr_set:
                    continue
                # A boolean repeat exit (`repeat body until
                # <bool>`): the boolean name resolves from the
                # call address (never matched by name); the
                # backward jump continues the loop, so `jne`
                # exits negated (probe REP2).
                name = boolean_call(sigs or {}, seg, off)
                if name is None:
                    continue
                exit = top
                until = split.body[n + 2].addr
                cond = name if bjcc == "je" else f"not {name}"
            if until in (goto_skip or ()):
                # Dissolved on split retry (see the repeat
                # line's site and _BlockedByFarGoto): the end
                # shape stays assembler bytes.
                continue
            top_idx = addr_index[top]
            san_hi = addr_index[exit] if exit != body_end else \
                len(split.body)
            if san_hi < n + 3:
                # The sanity range always covers the end shape;
                # R1 has no forward exit, so it ends there.
                san_hi = n + 3
            hib = exit if exit != top else until
            ok = True
            for m in range(top_idx, san_hi):
                ins = split.body[m]
                if ins.branch_target is not None \
                        and ins.mnemonic != "call" \
                        and not top <= ins.branch_target <= hib \
                        and ins.branch_target != body_end:
                    ok = False
                    break
                if ins.addr in labels:
                    for origin in jumpers.get(ins.addr, []):
                        if origin in consumed:
                            continue
                        if not top <= origin <= hib:
                            ok = False
                            break
                    if not ok:
                        break
            if not ok:
                continue
            taken = []
            cost, m = 0, n
            while cost < endlen and m < len(split.body):
                cost += len(split.body[m].raw)
                taken.append(split.body[m].addr)
                m += 1
            if cost != endlen \
                    or any(addr in labels for addr in taken[1:]):
                continue
            if any(addr in consumed for addr in taken):
                continue
            clash = False
            for f2, (c2, t2, _) in if_sites.items():
                if top < f2 < until < t2 or f2 < top < t2 < until:
                    clash = True
                    break
            if not clash:
                for t2, u2, x2 in accepted_rep:
                    if top < t2 < until < u2 or t2 < top < u2 < until:
                        clash = True
                        break
            if clash:
                continue
            if top in repeat_tops:
                continue
            accepted_rep.append((top, until, exit))
            repeat_tops[top] = until
            length = sum(len(split.body[k].raw)
                         for k in range(n, n + 3))
            repeat_ends[until] = (cond, length)
            consumed.update(taken)
    num_goto_targets = {target for (_, target, _)
                        in num_goto_sites.values()}
    num_labeled: Set[int] = set()
    goto_mid_targets = {target for (_, target, _)
                        in goto_sites.values()
                        if target != body_end}
    open_ifs: List[int] = []
    for i in split.body:
        while open_ifs and open_ifs[-1] == i.addr:
            items.append(_Line("  end;", stmt=True))
            open_ifs.pop()
        if i.addr in else_mids:
            # An if/else mid-block: the trailing skip's bytes
            # ride this line, and the join ref keeps the
            # splitter from cutting the else apart (like the
            # if line's own ref). The head address rides as
            # the site with it, so a pinned range dissolves
            # the whole if on retry.
            first, trailing_len, join = else_mids[i.addr]
            items.append(_Line("  end else begin", nbytes=trailing_len,
                               stmt=True, refs=(join,),
                               site=first))
        if i.addr in consumed and i.addr not in random_sites \
                and i.addr not in readln_sites \
                and i.addr not in trivial_sites \
                and i.addr not in call_sites \
                and i.addr not in readint_sites \
                and i.addr not in close_sites \
                and i.addr not in randomize_sites \
                and i.addr not in arith_sites \
                and i.addr not in if_sites \
                and i.addr not in goto_sites \
                and i.addr not in num_goto_sites \
                and i.addr not in strassign_sites \
                and i.addr not in write_sites \
                and i.addr not in repeat_ends:
            continue
        if i.addr in num_goto_targets and i.addr not in num_labeled:
            # A forward goto target gains its Pascal label
            # definition here, ahead of whatever line starts
            # it (stacked labels are legal - probe DBL). The
            # splitter's forward ranges keep the edge together
            # or name the head for the dissolve below.
            items.append(_Line(f"  {_pascal_label_name(i.addr)}:",
                               defs=(i.addr,), refs=(i.addr,),
                               plabel=True))
            num_labeled.add(i.addr)
        if i.addr in goto_mid_targets and i.addr not in num_labeled:
            # A dispatch-goto mid-body target gains the same
            # stacked Pascal definition (the `=` path only
            # ever targets body_end, whose label the tail
            # declares; probe GOTOP2 covers the `<>` form).
            items.append(_Line(f"  {_pascal_label_name(i.addr)}:",
                               defs=(i.addr,), refs=(i.addr,),
                               plabel=True))
        if i.addr in repeat_tops:
            # A pure marker: the label (if any) and any site also
            # starting here emit below, in order. The end address
            # rides as the site, so a split pinned by the whole
            # loop range dissolves the repeat back to bytes on
            # retry (see _BlockedByFarGoto).
            items.append(_Line("  repeat", nbytes=0, stmt=True,
                               refs=(repeat_tops[i.addr],),
                               site=repeat_tops[i.addr]))
        if i.addr in random_sites:
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:", defs=(i.addr,)))
            name, limit_text, addend, length = random_sites[i.addr]
            plus = f" + {addend}" if addend else ""
            items.append(_Line(f"  {name} := Random({limit_text}){plus};",
                               nbytes=length, stmt=True))
            continue
        if i.addr in random_expr_sites:
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:", defs=(i.addr,)))
            text, length = random_expr_sites[i.addr]
            items.append(_Line(f"  {text};", nbytes=length, stmt=True))
            continue
        if i.addr in readln_sites:
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:", defs=(i.addr,)))
            file_off, file_name, str_name, length = readln_sites[i.addr]
            items.append(_Line(f"  ReadLn({_file_argument(file_name, file_off)}"
                               f"{str_name});",
                               nbytes=length, stmt=True))
            continue
        if i.addr in trivial_sites:
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:", defs=(i.addr,)))
            name, arg_text, length = trivial_sites[i.addr]
            items.append(_Line(f"  {name}({arg_text});" if arg_text
                               else f"  {name};",
                               nbytes=length, stmt=True))
            continue
        if i.addr in call_sites:
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:", defs=(i.addr,)))
            name, length = call_sites[i.addr]
            items.append(_Line(f"  {name};", nbytes=length, stmt=True))
            continue
        if i.addr in readint_sites:
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:", defs=(i.addr,)))
            file_off, file_name, dest_name, terminator, length = \
                readint_sites[i.addr]
            name = "ReadLn" if terminator else "Read"
            items.append(_Line(f"  {name}({_file_argument(file_name, file_off)}"
                               f"{dest_name});",
                               nbytes=length, stmt=True))
            continue
        if i.addr in close_sites:
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:", defs=(i.addr,)))
            _, file_name, length = close_sites[i.addr]
            items.append(_Line(f"  Close({file_name});",
                               nbytes=length, stmt=True))
            continue
        if i.addr in randomize_sites:
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:", defs=(i.addr,)))
            items.append(_Line("  Randomize;",
                               nbytes=randomize_sites[i.addr], stmt=True))
            continue
        if i.addr in arith_sites:
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:", defs=(i.addr,)))
            dest_name, rhs, length = arith_sites[i.addr]
            items.append(_Line(f"  {dest_name} := {rhs};",
                               nbytes=length, stmt=True))
            continue
        if i.addr in repeat_ends:
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:", defs=(i.addr,)))
            cond_text, endlen = repeat_ends[i.addr]
            items.append(_Line(f"  until {cond_text};",
                               nbytes=endlen, stmt=True, defs=(i.addr,)))
            continue
        if i.addr in if_sites:
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:", defs=(i.addr,)))
            cond_text, target, header_len = if_sites[i.addr]
            # The head address rides as the site, so a split
            # pinned by the whole if-range dissolves the if
            # back to bytes on retry (see _BlockedByFarGoto).
            if i.addr in or_folds:
                folded = or_folds[i.addr]
                items.append(_Line(folded[0], nbytes=header_len,
                                   stmt=True, refs=(target,),
                                   site=i.addr))
                items.extend(_Line(line, cont=True) for line in folded[1:])
            else:
                items.append(_Line(f"  if {cond_text} then",
                                   nbytes=header_len, stmt=True, refs=(target,),
                                   site=i.addr))
            items.append(_Line("  begin", stmt=True))
            open_ifs.append(target)
            continue
        if i.addr in goto_sites:
            # `if S = 'lit' then goto Lxxxx;` (probe
            # GOTOP): the jne-over-jmp far lowering, the
            # header plus the jmp already consumed. The
            # goto references the body-end Pascal label
            # the tail below declares, so the target's
            # statement part must carry both (see the
            # suffix selection after the loop).
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:",
                                   defs=(i.addr,)))
            cond_text, target, header_len = goto_sites[i.addr]
            items.append(_Line(f"  if {cond_text} then "
                               f"goto {_pascal_label_name(target)};",
                               nbytes=header_len, stmt=True,
                               refs=(target,), site=i.addr))
            goto_line_idx[i.addr] = len(items) - 1
            continue
        if i.addr in num_goto_sites:
            # Forward numeric `if C then goto L`: same line
            # shape as the dispatch gotos, with the target's
            # label defined inline above.
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:",
                                   defs=(i.addr,)))
            cond_text, target, header_len = num_goto_sites[i.addr]
            items.append(_Line(f"  if {cond_text} then "
                               f"goto {_pascal_label_name(target)};",
                               nbytes=header_len, stmt=True,
                               refs=(target,), site=i.addr))
            num_goto_idx[i.addr] = len(items) - 1
            continue
        if i.addr in strassign_sites:
            # `S := 'lit';` (probe WLBODY): the 19-byte
            # bounded-copy shape.
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:",
                                   defs=(i.addr,)))
            var_name, lit_text, length = strassign_sites[i.addr]
            items.append(_Line(f"  {var_name} := {lit_text};",
                               nbytes=length, stmt=True))
            continue
        if i.addr in write_sites:
            # Body Write/WriteLn (item 4): the pre-entry
            # lowering (probes WL, W5, W678), drop+hoist. The
            # statement carries the shape's byte length, so the
            # splitter meters the bytes the Pascal code
            # regenerates; the records only these ranges name
            # already dropped from the pre-entry db listing. The
            # per-argument metric (see _write_extra_cost) rides
            # extra_cost, since the bytes alone under-meter the
            # far-call shapes and Error 124 would reject the
            # part.
            if i.addr in labels:
                items.append(_Line(f"  {labels[i.addr]}:",
                                   defs=(i.addr,)))
            _, groups, _, length, _, statement = write_sites[i.addr]
            items.append(_Line(statement[0], nbytes=length,
                               stmt=True,
                               extra_cost=_write_extra_cost(groups)))
            items.extend(_Line(line, cont=True) for line in statement[1:])
            continue
        if i.addr in labels:
            items.append(_Line(f"  {labels[i.addr]}:", defs=(i.addr,)))
        if i.mnemonic == "db":
            items.extend(_db_lines([_data_byte(b) for b in i.raw]))
            continue
        if entries and i.mnemonic == "call" \
                and i.branch_target in entries:
            target = entries[i.branch_target]
            base = starts.get(target) if starts else None
            offset = (i.branch_target - base) if base is not None else 0
            text = f"  TPD_CODE_PREFIX_{target:02X};"
            if offset > 0:
                hexs = f"{offset:X}"
                hexs = "0" + hexs if hexs[0] in "ABCDEF" else hexs
                text = (f"  asm call TPD_CODE_PREFIX_{target:02X} "
                        f"+ {hexs}h end;")
            elif target in headered:
                text = f"  asm call TPD_CODE_PREFIX_{target:02X} end;"
            items.append(_Line(text, nbytes=len(i.raw), call_to=target,
                                 span=(i.addr, i.end)))
            continue
        if var_names is not None:
            hit = word_const_assign(i)
            # `_var_name_map` also carries Text entries (for WriteLn);
            # a word store never targets one, and rendering against it
            # would be wrong, so the kind is checked here.
            if hit is not None and var_names.get(hit[0], ("", ""))[1] \
                    in ("word", "integer"):
                name, kind = var_names[hit[0]]
                value = hit[1]
                if kind == "integer" and value >= 0x8000:
                    value -= 0x10000
                items.append(_Line(f"  {name} := {value};",
                                    nbytes=len(i.raw), stmt=True))
                continue
        items.extend(_insn_lines(i, labels, system_seg,
                                 code_units, far_names,
                                 unit_entries))
    for head in sorted(num_goto_sites, reverse=True):
        # A target with no emission line starts nothing (its
        # address was consumed without a site head): the goto
        # cannot name it, so the shape dissolves back to bytes
        # here instead of dangling through the splitter.
        # Reverse order keeps the recorded indexes valid.
        target = num_goto_sites[head][1]
        if target not in num_labeled:
            gidx = num_goto_idx[head]
            items[gidx:gidx + 1] = [
                line for ins in num_goto_taken[head]
                for line in _data_fallback(ins, span=(ins.addr,
                                                      ins.end))]
            del num_goto_sites[head]
    while open_ifs:
        # A join at the very end of the body has no instruction
        # to close against; drain what the loop never reached.
        items.append(_Line("  end;", stmt=True))
        open_ifs.pop()
    _elide_begin_end(items)
    if goto_line_idx:
        # _elide_begin_end deletes lines and the num-goto
        # dissolve above inserts them, so indexes recorded
        # at emission are stale: re-resolve goto positions
        # by site address. Stale indexes would leave goto
        # lines inside the splitter's chain (inflating every
        # tail past the cap) and revert wrong lines below
        # (the analyzed tail family).
        _addrs = set(goto_line_idx)
        goto_line_idx = {}
        for _k, _line in enumerate(items):
            if _line.site in _addrs:
                goto_line_idx[_line.site] = _k
    body_end = split.body[-1].end if split.body else None
    if body_end is not None and body_end in labels:
        items.append(_Line(f"  {labels[body_end]}:", defs=(body_end,)))
        if goto_line_idx:
            # The dispatch gotos reference a procedure-scoped
            # label at the body end (probe GOTOP in
            # probes/py/goto_probe.py): the label opens the
            # final statement part, so every goto edge stays
            # inside one part (Error 82 keeps a label local
            # to its part).
            items.append(_Line(
                f"  {_pascal_label_name(body_end)}:",
                defs=(body_end,), refs=(body_end,),
                plabel=True))
            # Only a suffix of the sites converts: TPC's Error
            # 124 caps the body envelope (see _BODY_TARGET), and
            # a tail from the first site to the label metering
            # over it reverts to bytes. Tails meter in the
            # splitter's accounting
            # (line costs plus one block charge per statement,
            # piece call, or Pascal label; the body-only label
            # index matches the splitter's combined one for
            # every tail line, whose references all resolve to
            # body lines or to pre-entry lines a whole-body
            # index also resolves backwards).
            dix: Dict[int, int] = {}
            for k, line in enumerate(items):
                for target in line.defs:
                    dix[target] = k
            tail = 0.0
            meter: Dict[int, float] = {}
            closed = True
            for k in range(len(items) - 1, -1, -1):
                line = items[k]
                cost = _line_cost(line, dix, k)
                if line.stmt or line.call_to is not None \
                        or line.plabel:
                    closed = True
                elif closed:
                    # A run opens where _asm_block opens one;
                    # consecutive Pascal statements share it.
                    cost += _BLOCK_EXTRA
                    closed = False
                tail += cost
                meter[k] = tail
            # The splitter's cut walk moves a cut that would
            # fall inside a converted `if` body or repeat
            # loop out to the outermost range start
            # containing it (the `ranges` adjustment in
            # _split_statements), so the final statement part
            # starts at that chain's result, not at the first
            # converted dispatch line. Simulate the chain over
            # the non-dispatch ranges (a dispatch range never
            # applies: its start is at or past the boundary
            # the chain descends from, and a reverted site
            # carries no range at all): the boundary is the
            # earliest dispatch line whose chain result's
            # tail meters at or under _STMT_TARGET.
            base_ranges = []
            goto_set = set(goto_line_idx.values())
            for idx, line in enumerate(items):
                if line.insn is None and line.refs \
                        and idx not in goto_set:
                    ends = [dix[target] for target in line.refs
                            if target in dix]
                    if ends and max(ends) > idx:
                        base_ranges.append((idx, max(ends)))
            boundary = len(items)
            for start in sorted(goto_line_idx.values()):
                cut = start
                while True:
                    cands = [rs for rs, re in base_ranges
                             if rs < cut <= re]
                    if not cands:
                        break
                    cut = min(cands)
                # The surviving suffix fits the body envelope (a
                # single-part body carries every goto edge inside
                # one part); a body that still splits dissolves
                # the pinning gotos back to bytes instead (see
                # _BlockedByFarGoto and goto_skip).
                if meter[cut] <= _BODY_TARGET:
                    boundary = start
                    break
            for addr, gidx in sorted(
                    goto_line_idx.items(),
                    key=lambda site: site[1], reverse=True):
                if gidx >= boundary:
                    continue
                # Revert to the nine original instructions
                # (the same lines the emission loop's tail
                # emits); the jmp keeps the body-end reference
                # the splitter re-enters as data, byte for byte
                # the pre-conversion rendering. The reverted
                # bytes are no longer converted, so they leave
                # `consumed` again (the literal-ownership rule
                # at the end of this function reads it).
                items[gidx:gidx + 1] = [
                    line for ins in goto_taken[addr]
                    for line in _insn_lines(
                        ins, labels, system_seg, code_units,
                        far_names, unit_entries)]
                consumed.difference_update(
                    ins.addr for ins in goto_taken[addr])
            if boundary == len(items):
                # No tail fits: the label has no reference.
                items.pop()
    _fuse_and_ifs(items, {line for folded in or_folds.values()
                          for line in folded})
    _fuse_then_begin(items)
    # Converted body compares name their literals in Pascal
    # statements, so the main block pools those records at its part
    # head and a pre-entry db copy would double them in place (see
    # cond_drops above). A record drops only while every `mov di`
    # namer on either side sits inside a converted range: the body
    # side checks `consumed` (every converted statement pools the
    # records its shape names), and a pre-entry namer at all vetoes
    # the drop, since only the containing statement's own pooling
    # keeps a raw reference's bytes at their original offset.
    if cond_drops is not None and cond_lit:
        pre_refs = _literal_namers(pre_insns) if pre_insns else {}
        body_refs = _literal_namers({0: split.body})
        for first, lits in cond_lit.items():
            for lit in lits:
                if lit in hoisted or lit in cond_drops \
                        or pre_refs.get(lit):
                    continue
                positions = body_refs.get(lit, [])
                if positions and all(p in consumed for p in positions):
                    cond_drops.add(lit)
    return items


def _snap_bounds(bounds: List[Tuple[int, int]],
                 lines: List[_Line]) -> List[Tuple[int, int]]:
    """Move each internal bound to the end of the emission unit
    covering it, so no db line or instruction is split across
    pieces (bounds already avoid straddling instructions)."""
    spans = sorted({line.span for line in lines if line.span is not None})
    out = [bounds[0][0]]
    for _, hi in bounds[:-1]:
        for start, end in spans:
            if start < hi < end:
                hi = end
                break
        out.append(hi)
    return list(zip(out, out[1:] + [bounds[-1][1]]))


def _trim_piece(data: bytes, refs: Set[int], part: List[_Line],
                end: int, total: int,
                param_ends: FrozenSet[int] = frozenset()) -> None:
    """Drop a trailing original RET byte in place: TPC appends
    RET to every `assembler;` procedure, so the appended byte
    replaces the source byte instead of shifting what follows.
    Keeps the byte when it is not a RET or when a kept line
    references it (a shared epilogue), and drops it from a data
    run that ends on it (a string record can cover the RET).
    A parameterized piece (see _span_pieces) ends on `ret N`
    instead: declared parameters regenerate the callee-cleaned
    epilogue, so the original three bytes drop the same way.
    The last piece (end == total) trims too: code follows it
    in the segment (the startup glue and main block), so an
    untrimmed RET shifts all of it by the appended byte."""
    if end > total or not part:
        return
    if end in param_ends and data[end - 3:end - 2] == b"\xC2":
        if any(b in refs for b in (end - 3, end - 2, end - 1)):
            return
        while part and part[-1].span == (end - 3, end):
            part.pop()
        if part and part[-1].insn is None and part[-1].span is not None \
                and part[-1].span[1] == end:
            last = part[-1]
            part[-1:] = _data_lines(data, last.span[0], end - 3)
        return
    if data[end - 1] != 0xC3:
        return
    if end - 1 in refs:
        return
    while part and part[-1].span == (end - 1, end):
        part.pop()
    if part and part[-1].insn is None and part[-1].span is not None \
            and part[-1].span[1] == end:
        last = part[-1]
        part[-1:] = _data_lines(data, last.span[0], end - 1)


def _data_lines(data: bytes, start: int, end: int, indent: str = "    ",
                max_line: int = 120) -> List[_Line]:
    """Data bytes [start, end) as wrapped `db` _Line records (no labels)."""
    if start >= end:
        return []
    lines, cursor = [], start
    for text, size, span in _emit_db_spans(_db_string_items(data[start:end]),
                                           indent, max_line, cursor):
        lines.append(_Line(text, nbytes=size, span=span))
        cursor = span[1]
    return lines


def _split_straddlers(data: bytes, bounds: List[Tuple[int, int]],
                      pieces: List[List[_Line]]) -> None:
    """Cut a data line that runs past its piece's end, in place.

    A string record detector false positive can cover a span's final
    RET, so the data run holding a piece's last byte may reach into
    the next piece; _trim_piece needs that line to end where the
    piece does to drop the RET byte. Instruction lines never cross a
    span bound (a span ends on an instruction boundary), and a run
    already ends on a label placed inside it, so at most the piece's
    last line is touched and the bytes keep their order.
    """
    for index in range(len(bounds) - 1):
        hi = bounds[index][1]
        head: List[_Line] = []
        tail: List[_Line] = []
        for line in pieces[index]:
            span = line.span
            if line.insn is None and span is not None \
                    and span[0] < hi < span[1]:
                indent = line.text[:len(line.text) - len(line.text.lstrip())]
                head.extend(_data_lines(data, span[0], hi, indent))
                tail.extend(_data_lines(data, hi, span[1], indent))
            else:
                head.append(line)
        pieces[index] = head
        if tail:
            pieces[index + 1][:0] = tail


def _fit_range(data: bytes, code: List[Insn], lines: List[_Line],
               lo: int, hi: int, depth: int = 0) -> List[List[_Line]]:
    """Split lines (spans within [lo, hi)) into metric-fitting
    groups, cutting at RET-aligned bounds; see _chunk_bounds.
    A range with no inner candidate is left for the statement
    splitter, whose cut costs one untrimmed RET byte."""
    bounds = _snap_bounds(_chunk_bounds(data, code, lo, hi), lines)
    parts = _split_chunks(lines, bounds)
    refs = {t for line in lines for t in line.refs}
    out: List[List[_Line]] = []
    for (slo, shi), part in zip(bounds, parts):
        _trim_piece(data, refs, part, shi, len(data))
        if _group_metric(part) <= _STMT_TARGET or depth >= 5 \
                or shi - slo <= 1:
            out.append(part)
            continue
        sub = _chunk_bounds(data, code, slo, shi)
        if len(sub) <= 1:
            out.append(part)
        else:
            out.extend(_fit_range(data, code, part, slo, shi, depth + 1))
    return [part for part in out if part]


def _chunk_pieces(data: bytes, relocs: Set[int],
                  items: List[_Line]) -> List[List[_Line]]:
    """Pre-entry lines as RET-aligned chunk groups (see
    _chunk_bounds); cross-chunk label references are left for
    _convert_cross_chunk, which sees every piece at once."""
    _, _, pre_insns = _pre_entry_segments(data, relocs)
    code = [i for insns in pre_insns.values() for i in insns]
    return _fit_range(data, code, items, 0, len(data))


def _mark_plain(data: bytes, groups: List[List[_Line]],
                plain: Set[int]) -> None:
    """Tag the pieces whose span starts in `plain`, in place.

    A plain piece's own `55 8B E5` frame and `5D C3` epilogue are
    dropped from its lines: TPC regenerates exactly those five bytes for
    a plain `{$S-}` procedure (probe PFRAME), so keeping the originals
    would emit them twice. The remaining lines keep their bytes and
    order, so every offset inside the piece is unchanged.
    """
    for group in groups:
        spans = [line.span for line in group if line.span is not None]
        if not spans:
            continue
        start = min(s0 for s0, _ in spans)
        stop = max(e for _, e in spans)
        if start not in plain:
            continue
        kept: List[_Line] = []
        for line in group:
            span = line.span
            # Drop the frame at the piece's head and the epilogue at its
            # tail; a line covering either is a whole instruction there.
            if line.is_comment or span is None:
                kept.append(line)
                continue
            if start <= span[0] < start + 3 or stop - 2 <= span[0] < stop:
                continue
            kept.append(line)
        group[:] = kept
        if group:
            group[0].plain = True


def _span_pieces(data: bytes, relocs: Set[int],
                 items: List[_Line],
                 param_ends: FrozenSet[int] = frozenset()
                 ) -> List[List[_Line]]:
    """Pre-entry lines as one piece per span end a plain RET can end on.

    A piece runs from the previous cut (or from the start) to its own
    cut, so it carries the const run that precedes that span and ends
    on a plain RET byte: TPC appends a plain RET to every
    `assembler;` procedure, and _trim_piece drops the original byte
    so the appended one replaces it instead of shifting the code
    that follows. A span ending in `ret N` cannot be cut, because
    TPC's RET carries no parameter count, so it joins the next
    cuttable span's piece - unless its end is in `param_ends`
    (recovered parameterized spans, see recover_pre_entry_params):
    declared parameters regenerate the callee-cleaned epilogue,
    so it cuts and trims like a plain end. The const run after
    the last span precedes the main block, where the pre-entry
    ends, so it joins the last piece. A pre-entry with no
    cuttable span falls back to the RET-aligned chunker (see
    _chunk_bounds), as does a piece too big for one statement
    part. Cross-piece label references are left for
    _convert_cross_chunk, which sees every piece at once."""
    spans: List[Tuple[int, int]] = []
    for start, end in _procedure_spans(data):
        if not spans or start >= spans[-1][1]:
            spans.append((start, end))  # a prologue inside a span stays in it
    if not spans:
        return _chunk_pieces(data, relocs, items)
    _, _, pre_insns = _pre_entry_segments(data, relocs)
    code = [i for insns in pre_insns.values() for i in insns]
    refs = {t for line in items for t in line.refs}
    bounds: List[Tuple[int, int]] = []
    previous = 0
    for _, end in spans:
        if end in param_ends and end < len(data) \
                and data[end - 3:end - 2] == b"\xC2" \
                and not any(b in refs
                            for b in (end - 3, end - 2, end - 1)):
            bounds.append((previous, end))
            previous = end
        elif end < len(data) and data[end - 1] == 0xC3 \
                and (end - 1) not in refs:
            bounds.append((previous, end))
            previous = end
    bounds.append((previous, len(data)))
    parts = _split_chunks(items, bounds)
    _split_straddlers(data, bounds, parts)
    out: List[List[_Line]] = []
    for (lo, hi), part in zip(bounds, parts):
        _trim_piece(data, refs, part, hi, len(data), param_ends)
        if _group_metric(part) <= _STMT_TARGET:
            out.append(part)
        else:
            out.extend(_fit_range(data, code, part, lo, hi))
    return [part for part in out if part]


def _resolve_p_line(data: bytes, line: _Line, target: int,
                    entries: Dict[int, int], groups: List[List[_Line]],
                    applied_runs: Dict[int, int],
                    run_set: FrozenSet[int],
                    ) -> Optional[List[_Line]]:
    """BASM lines for a `Pxxxx(...)`/`Pxxxx;` line to a pre-entry span, else None.

    The bridge never declares P-names (wrappers are
    TPD_CODE_PREFIX_XX), so a Pascal call into another
    pre-entry span cannot link as spelled - but its pushes
    plus a TPD piece call reconstitute the exact bytes (the
    _convert_cross_chunk form through the callee's own
    piece). The line's span covers exactly the push sequence
    plus the call (see _emit_span), so re-decoding it must
    yield contiguous setup instructions (mov/push/lea/les/
    lds only, no branches or far transfers) plus one bare
    near call to `target`; anything else declines. A setup
    far pointer built from a run literal declines too: the
    splice drops the const run, and TPC never re-pools a
    literal from a numeric reference. The callee piece must
    already be whole (see _STMT_TARGET): a later statement
    split would move the folded offset. Unit-aimed P-lines
    never reach here (the caller filters by located starts).
    """
    span = line.span
    if span is None:
        return None
    lo, hi = span
    if not 0 <= lo < hi <= len(data):
        return None
    insns = disassemble(data[lo:hi], lo, set())
    if not insns or any(b.addr != a.end
                        for a, b in zip(insns, insns[1:])):
        return None
    if sum(len(i.raw) for i in insns) != hi - lo:
        return None
    *setups, call = insns
    if call.mnemonic != "call" or call.raw[:1] != b"\xE8" \
            or len(call.raw) != 3 \
            or call.branch_target != target \
            or call.far_call is not None:
        return None
    for ins in setups:
        if ins.mnemonic not in ("mov", "push", "lea", "les", "lds") \
                or ins.branch_target is not None \
                or ins.far_call is not None:
            return None
    for pos, ins in enumerate(setups):
        # Only a paired far-pointer construction counts (`mov`
        # feeding both `push cs` and its offset push); bare
        # word immediates that merely equal a run offset are
        # harmless, since no segment push consumes them.
        match = re.fullmatch(r"mov (di|si|bx), (0x[0-9a-f]+|\d+)",
                             ins.text)
        if match is None:
            continue
        text = match.group(2)
        value = int(text, 16) if text[:2] == "0x" else int(text)
        if value not in run_set:
            continue
        rest = [nxt.text for nxt in setups[pos + 1:]]
        try:
            seg_at = rest.index("push cs")
        except ValueError:
            continue
        if f"push {match.group(1)}" in rest[seg_at + 1:]:
            return None
    pidx = entries.get(target)
    if pidx is None or not 0 <= pidx < len(groups):
        return None
    if target in applied_runs:
        base = applied_runs[target]
    else:
        spans = [ln.span for ln in groups[pidx] if ln.span is not None]
        if not spans:
            return None
        base = min(s0 for s0, _ in spans)
    if base > target:
        return None
    if _group_metric(groups[pidx]) > _STMT_TARGET:
        return None
    out = [_Line("    " + basm(ins, {}, None), nbytes=len(ins.raw),
                 insn=ins, span=(ins.addr, ins.end))
           for ins in setups]
    out.append(_Line(_tpd_piece_call(pidx, target - base),
                     nbytes=len(call.raw), insn=call,
                     span=(call.addr, call.end)))
    return out


def _splice_cost(lines: List[_Line]) -> Tuple[int, int]:
    """(raw System calls, BASM instructions) left in a piece's lines."""
    asm = [line for line in lines if line.insn is not None]
    return (sum(1 for line in asm if "TPDR" in line.text), len(asm))


def _splice_cost_le(a: Tuple[int, int], b: Tuple[int, int]) -> bool:
    return a[0] <= b[0] and a[1] <= b[1]


def _run_records_tile(data: bytes, candidate) -> bool:
    """Whether the candidate's claimed run tiles into its records.

    The shell replacement drops the victim's run bytes, so the run
    must be fully owned: every byte from `run_start` to `start`
    sits in exactly one claimed length-prefixed record. An empty
    run owns vacuously (records must be empty too).
    """
    if candidate.run_start == candidate.start:
        return not candidate.records
    pos = candidate.run_start
    for rec in sorted(candidate.records):
        if rec != pos or rec >= len(data):
            return False
        pos += data[rec] + 1
    return pos == candidate.start


def _split_fused_shell_piece(data: bytes, groups: List[List[_Line]],
                             entries: Dict[int, int],
                             starts: Optional[Dict[int, int]],
                             bases: Dict[int, int],
                             backup: Dict[int, List[_Line]],
                             located: List[Tuple[int, int]],
                             index: int, candidate):
    """Split a fused piece at a shell candidate's end, else None.

    An `enter`-head `ret N` span never takes a main-layer cut (see
    _param_cut_ends: no header alone regenerates its fused
    allocation), so a chain of them lands in one piece and every
    member fails the shell boundary. Only the shell splice, which
    declares the locals and parameters, can own those - so it cuts
    them itself: when the piece runs past the candidate's end into
    a later located span, the end is a located procedure end, no
    line straddles it, and the run is fully owned (see
    _run_records_tile), the piece splits there and the head
    retries below. Later members find their sub-pieces through
    the entry fallback (candidates run in span order). The
    returned record reverts the split (see _revert_shell_split);
    1:1 pieces never split and behave exactly as before.
    """
    if starts is None or not _run_records_tile(data, candidate):
        return None
    group = groups[index]
    ranges = [line.span for line in group if line.span is not None]
    if not ranges:
        return None
    end = candidate.end
    hi = max(e for _, e in ranges)
    if hi <= end:
        return None
    if end not in {e for _, e in located}:
        return None
    if not any(end <= s < hi for s, _ in located):
        return None
    for s0, s1 in ranges:
        if s0 < end < s1:
            return None
    head: List[_Line] = []
    tail: List[_Line] = []
    seen_tail = False
    for line in group:
        if line.span is not None:
            seen_tail = seen_tail or line.span[0] >= end
            (tail if line.span[0] >= end else head).append(line)
        elif line.defs:
            (tail if min(line.defs) >= end else head).append(line)
        elif seen_tail:
            tail.append(line)
        else:
            head.append(line)
    head_spans = [l.span for l in head if l.span is not None]
    tail_spans = [l.span for l in tail if l.span is not None]
    if not head_spans or not tail_spans:
        return None
    saved = (list(group), dict(entries), dict(starts),
             dict(bases), dict(backup))
    new_index = index + 1
    groups[index] = head
    groups.insert(new_index, tail)
    shifted = {}
    for addr, idx in entries.items():
        if idx > index:
            idx += 1
        elif idx == index and addr >= end:
            idx = new_index
        shifted[addr] = idx
    entries.clear()
    entries.update(shifted)
    for table in (starts, bases, backup):
        shifted_table = {idx + 1 if idx > index else idx: val
                         for idx, val in table.items()}
        table.clear()
        table.update(shifted_table)
    starts[index] = min(s for s, _ in head_spans)
    starts[new_index] = min(s for s, _ in tail_spans)
    return saved


def _revert_shell_split(groups: List[List[_Line]],
                        entries: Dict[int, int],
                        starts: Optional[Dict[int, int]],
                        bases: Dict[int, int],
                        backup: Dict[int, List[_Line]],
                        index: int, saved) -> None:
    """Undo a fused-piece split that declined below."""
    assert starts is not None  # a split needs starts (see above)
    group, saved_entries, saved_starts, saved_bases, saved_backup = saved
    groups[index] = group
    del groups[index + 1]
    entries.clear()
    entries.update(saved_entries)
    starts.clear()
    starts.update(saved_starts)
    bases.clear()
    bases.update(saved_bases)
    backup.clear()
    backup.update(saved_backup)


def _splice_pre_entry_unit_spans(
        data: bytes, groups: List[List[_Line]], entries: Dict[int, int],
        spans, cut_starts: FrozenSet[int] = frozenset(),
        starts: Optional[Dict[int, int]] = None,
        ) -> Tuple[Set[int], Dict[int, Tuple[str, Optional[str]]],
                       Dict[int, int]]:
    """Replace eligible raw near-span bodies with unit-backend output.

    `spans` comes from ``unit_reconstruct.scan_pre_entry_spans``.  The
    main-side wrapper deliberately keeps the original near frame and final
    ``pop bp`` as BASM: unlike a physical unit procedure, it can have locals
    or arguments which this experimental bridge has not declared.  The unit
    renderer supplies only the body and owns its immediately preceding,
    fully-tiled literal run.  A conservative group-boundary check makes the
    splice all-or-nothing - a ret-N neighbour or a trailing data run leaves
    the established pre-entry path untouched.

    Returns (applied, headers, bases): `applied` the spliced span
    starts, `headers` span start -> (`(params)` declaration
    text, result type or None; see param_decl_text) for
    spliced parameterized spans, whose wrapper procedure
    carries the recovered parameters so TPC regenerates the
    callee-cleaned epilogue, and
    `bases` piece index -> span start for spliced pieces
    (their const run drops from the lines and pools ahead of
    the code, so the procedure enters on the span itself; see
    _convert_cross_chunk). A ret-N span the default route
    already cut and declared is never offered. A replacement
    that leaves more raw System calls or BASM instructions
    than the default route's lines declines (_splice_cost). A parameterized span without a
    declarable slot stays unspliced: a header-less wrapper
    could not feed its `ret N`. `starts` maps piece index to
    first byte (kept aligned when a fused piece splits); None
    disables splitting, for callers without pieces.
    """
    located = []
    for start, end in _procedure_spans(data):
        if not located or start >= located[-1][1]:
            located.append((start, end))
    applied: Set[int] = set()
    headers: Dict[int, Tuple[str, Optional[str]]] = {}
    bases: Dict[int, int] = {}
    backup: Dict[int, List[_Line]] = {}
    located_starts = {start for start, _ in located}
    # Span order: splitting a fused piece uncovers later members
    # for the entry fallback below, so earlier spans apply first.
    for candidate in sorted(spans, key=lambda c: c.start):
        index = entries.get(candidate.start)
        if index is None:
            # The default route drops a span's regenerable head
            # frame (`55 89 E5`), so the piece's first spanned
            # line can sit up to three bytes past the span start
            # and the entry map misses it. Fall back to the piece
            # starting there; the boundary and overlap gates below
            # still vet it, and the entry is recorded so calls,
            # starts and the P-call resolution below see the
            # piece through its span entry like the mapped ones.
            for i, group in enumerate(groups):
                bounds = [line.span for line in group
                          if line.span is not None]
                if not bounds:
                    continue
                head = min(start for start, _ in bounds)
                if candidate.start <= head <= candidate.start + 3:
                    index = i
                    entries[candidate.start] = i
                    break
        if index is None and candidate.shell is not None:
            # A span living inside its piece (a leading literal
            # run sits ahead of it): the shell owns the run, so
            # the boundary below vets the whole piece.
            for i, group in enumerate(groups):
                bounds = [line.span for line in group
                          if line.span is not None]
                if not bounds:
                    continue
                lo_b = min(start for start, _ in bounds)
                hi_b = max(end for _, end in bounds)
                if lo_b <= candidate.start < hi_b:
                    index = i
                    entries[candidate.start] = i
                    break
        if index is None or not 0 <= index < len(groups):
            continue
        group = groups[index]
        ranges = [line.span for line in group if line.span is not None]
        if not ranges:
            continue
        lo = min(start for start, _ in ranges)
        hi = max(end for _, end in ranges)
        if candidate.shell is not None:
            # Whole shell: the replacement is the body alone, and
            # TPC rebuilds frame, check, locals and epilogue from
            # the header and the declarations (probes in
            # probes/py/nearframe_probe.py). The piece must hold
            # this span and its run, nothing else.
            needs, decl, var_decls, funct = candidate.shell
            split = _split_fused_shell_piece(
                data, groups, entries, starts, bases, backup,
                located, index, candidate)
            if split is not None:
                group = groups[index]
                ranges = [line.span for line in group
                          if line.span is not None]
                lo = min(start for start, _ in ranges)
                hi = max(end for _, end in ranges)
            frame = (needs, tuple(var_decls))
            # The piece's leading notes (`{ code at ... }`) stay.
            notes = []
            for line in group:
                if line.span is not None \
                        and line.span[0] >= candidate.start:
                    break
                if line.is_comment and line.span is None:
                    notes.append(replace(line, frame=frame))
            replacement = notes + [replace(line, frame=frame)
                           for line in candidate.lines
                           if not line.plabel
                           or dict(candidate.labels).get(line.defs[0])
                           == f"L{line.defs[0]:04X}"]
            if _run_records_tile(data, candidate) \
                    and not (lo < candidate.run_start
                             or hi > candidate.end
                             or hi < candidate.end - 3
                             or any(start != candidate.start
                                    and any(not (line_end <= start
                                                 or line_start >= end)
                                            for line_start, line_end
                                            in ranges)
                                    for start, end in located)) \
                    and len(replacement) \
                    == len(notes) + len(candidate.lines) \
                    and len(replacement) != len(notes) \
                    and _splice_cost_le(_splice_cost(replacement),
                                        _splice_cost(group)) \
                    and _group_metric(replacement) <= _STMT_TARGET:
                backup.setdefault(index, list(groups[index]))
                groups[index][:] = replacement
                applied.add(candidate.start)
                if decl:
                    headers[candidate.start] = (decl, funct)
                bases[index] = candidate.start
            elif split is not None:
                _revert_shell_split(groups, entries, starts,
                                    bases, backup, index, split)
            continue
        # The wrapper must own this literal run and this one
        # cuttable near span.  _span_pieces removes its final
        # C3 - or its final `ret N` for a parameterized piece -
        # so the visible end is the whole span, one byte before
        # it, or (parameterized only) three bytes before it.
        # The main path may already have folded leading run
        # records into its own statements, so the first spanned
        # line can sit past run_start; the unit renderer
        # re-pools the whole run either way. A piece that
        # starts before the run would be borrowing a
        # neighbour's bytes, which is the only hard stop.
        allowed_ends = (candidate.end - 1, candidate.end)
        if candidate.params:
            allowed_ends = (candidate.end - 3, candidate.end - 1,
                            candidate.end)
        plain = bool(group[0].plain)
        if plain:
            # A plain piece already lost its `55 8B E5` frame and
            # `5D C3` epilogue (_mark_plain: TPC regenerates both
            # for a plain procedure), so its lines end two bytes
            # before the span end.
            if candidate.has_params or candidate.sized_frame:
                continue
            allowed_ends = (candidate.end - 2,)
        if lo < candidate.run_start or hi not in allowed_ends:
            continue
        if any(start != candidate.start
               and any(not (line_end <= start or line_start >= end)
                       for line_start, line_end in ranges)
               for start, end in located):
            continue
        decl = ""
        if candidate.has_params:
            if not candidate.params:
                # A zero-parameter wrapper cannot feed `[bp+N]`
                # reads (see PreEntrySpan).
                continue
            decl = param_decl_text(candidate.params, True)
            if not decl:
                # Nothing declarable (link/result slots only):
                # a header-less wrapper could not feed `ret N`.
                continue
            if not candidate.sized_frame \
                    and not (data[candidate.start + 3:
                                  candidate.start + 5] == b"\x31\xC0"
                             and data[candidate.start + 5:
                                      candidate.start + 6] == b"\x9A"):
                # The raw frame survives the splice (see head
                # below) for the emission's checked-pair drop
                # to remove: without a `xor ax, ax` StackCheck
                # pair (sized frames carry their own explicit
                # path) TPC would regenerate the frame on top
                # of the original bytes.
                continue
        if candidate.sized_frame and any(
                line.span is not None
                and candidate.start <= line.span[0]
                < candidate.start + 3
                and (line.stmt or line.call_to is not None)
                for line in group):
            # The dropped frame region holds a converted
            # statement the renderer does not cover; keeping
            # it would double the bytes, dropping it would
            # lose them.
            continue
        head = []
        for line in group:
            if plain and line.span is not None:
                break
            if line.span is not None:
                if line.span[0] < candidate.start:
                    # A const-run record: the unit statements
                    # name those literals, so TPC pools them
                    # itself (see _plain_spans) and a db copy
                    # here would double the bytes.
                    continue
                if candidate.sized_frame:
                    # An explicit frame (see PreEntrySpan):
                    # TPC regenerates the bare frame under
                    # `$S-`, so the raw frame lines drop
                    # (parameterized wrappers declare their
                    # parameters alike, so the same drop
                    # applies); the prologue middle and
                    # epilogue stay explicit in the renderer
                    # lines.
                    if line.span[0] < candidate.start + 3:
                        continue
                    break
                if line.span[0] >= candidate.start + 3:
                    break
            # span-less lines are the piece's notes and the
            # span-start label definition; the label line
            # carries the defs _convert_cross_chunk maps
            # cross-piece near calls by, so it must survive
            # the splice even though the emitter drops it as
            # dead once those calls fold to `call ... + offh`.
            head.append(line)
        # The wrapper supplies the final near RET itself.  Normally
        # _trim_piece already removed it; discard it defensively if a
        # reference made the raw line survive.  An explicit frame
        # drops the final pop too (TPC appends `pop bp; ret`
        # itself, probe P1 in probes/py/epilogue_probe.py).  A
        # parameterized wrapper likewise drops the `pop bp; ret N`
        # tail: declared parameters regenerate the callee-cleaned
        # epilogue (every PARAM corpus routine ends
        # `mov sp,bp / pop bp / ret N` from its header alone).
        whole = candidate.sized_frame or bool(candidate.params) or plain
        tail = [] if whole else [
            line for line in group if line.span is not None
            and candidate.end - 2 <= line.span[0] < candidate.end - 1]
        if (not head and not plain) or (not tail and not whole):
            continue
        label_at = dict(candidate.labels)
        replacement = list(head)
        for line in candidate.lines:
            if line.plabel:
                # A Pascal label definition: the scan declared
                # a name for this address, so validate it before
                # the line's defs ride into the piece (cross-
                # piece near calls fold by them).
                target = line.defs[0]
                if label_at.get(target) != f"L{target:04X}":
                    replacement = []
                    break
            # The renderer already contains its own `asm`
            # delimiters, so each line rides `stmt` and is
            # visible to the surrounding wrapper rather than
            # asking _asm_block to wrap it again; the statement
            # and instruction lines carry their byte counts,
            # spans, and branch targets so the Error 124
            # statement metric meters them at the real rates
            # instead of the bare-statement floor.
            replacement.append(line)
        if not replacement:
            continue
        if not whole:
            replacement.extend(tail)
        elif _group_metric(replacement) > _STMT_TARGET:
            # An explicit frame cannot survive a statement
            # split (a later part's BASM would read another
            # procedure's frame); decline instead.  A
            # parameterized wrapper splits no better (its tail
            # procedure would carry no header), so the same
            # whole-or-nothing applies.
            continue
        if not _splice_cost_le(_splice_cost(replacement),
                               _splice_cost(group)):
            # Convergence ratchet: the unit renderer takes a main
            # procedure only where it leaves no more raw System
            # calls and no more BASM instructions than the
            # main-only rows; the spans it loses name the rows it
            # still lacks.
            continue
        if plain:
            # The piece stays plain: its first line carries the
            # flag the emitter reads (see _mark_plain).
            replacement = [replace(replacement[0], plain=True)] \
                + replacement[1:]
        backup.setdefault(index, list(groups[index]))
        groups[index][:] = replacement
        applied.add(candidate.start)
        if decl:
            headers[candidate.start] = (decl, None)
        bases[index] = candidate.start
    by_start = {c.start: c for c in spans}
    for start in list(applied):
        # A `Pxxxx(...);`/`Pxxxx;` line naming a located
        # pre-entry span cannot link as spelled: bridge
        # wrappers are TPD_CODE_PREFIX_XX, so no P-name is
        # ever declared for one. The same spelling aimed at
        # a unit entry (see attempt_trivial) resolves
        # through the unit's interface and links clean, so
        # only pre-entry targets resolve here - into their
        # pushes plus a TPD piece call (see _resolve_p_line),
        # which keeps the exact bytes through the callee's
        # own piece. Anything unresolvable declines the whole
        # candidate, restored below.
        index = entries.get(start)
        if index is None:
            continue
        candidate = by_start.get(start)
        run_set = frozenset(candidate.records) \
            if candidate is not None else frozenset()
        resolved: List[_Line] = []
        ok = True
        for line in groups[index]:
            match = re.match(r"\s*P([0-9A-F]{4})\b", line.text)
            target = int(match.group(1), 16) \
                if match is not None else None
            if target is None or target not in located_starts:
                resolved.append(line)
                continue
            callee = entries.get(target)
            if callee is not None and callee < index \
                    and line.text.lstrip().startswith(f"P{target:04X}(") \
                    and (target in headers or target in cut_starts):
                # A call to a declared, headered piece (a ret-N span
                # the splice or the default route gave its parameters)
                # is a Pascal call by the piece's name: TPC pushes the
                # arguments and the literal pointers itself, and the
                # procedure symbol sits on the span entry.
                resolved.append(replace(line, text=line.text.replace(
                    f"P{target:04X}", f"TPD_CODE_PREFIX_{callee:02X}", 1)))
                continue
            fixed = _resolve_p_line(data, line, target, entries,
                                    groups,
                                    {s: by_start[s].start
                                     for s in applied
                                     if s in by_start},
                                    run_set)
            if fixed is None:
                ok = False
                break
            resolved.extend(fixed)
        if not ok:
            groups[index][:] = backup[index]
            applied.discard(start)
            headers.pop(start, None)
            bases.pop(index, None)
        else:
            groups[index][:] = resolved
    return applied, headers, bases


# ---------------------------------------------------------------------------
# Synthetic global var section (TP 7.0 `asm` dialect only)
#
# TP 7.0 starts the program's own data at ds:0052h once the program
# performs file I/O, and at ds:0050h otherwise. Reconstructing
# procedure-level constants needs the globals in declaration order so
# TPC reproduces the original offsets. The declarations are derived
# from the image alone:
#
# - The verified code stream (pre-entry procedure spans plus the main
#   block) holds the real data references: bare ds-relative memory
#   operands, and mov di,<imm> / push ds / push di pointer pushes.
# - Pointer-pushed addresses are the 256-byte file and string
#   variables; the statement shape around each push tells the two
#   apart (a compare jump or a second pointer inside the statement
#   means a string; a lone first pointer means a Text file).
# - Word references that move in adjacent pairs (consecutive pair
#   pushes, or paired loads into two different registers) are the
#   halves of 32-bit longints.
# - Word references used unsigned (a direct compare feeding
#   ja/jae/jb/jbe, a load feeding `xor dx, dx`, or an unsigned
#   mul/div operand) are Word variables; every other word
#   reference defaults Integer. Dense byte
#   references form byte runs (per-cell scalars up to 32 bytes,
#   arrays beyond), and gaps between variables are unreferenced
#   storage. Common sizes prefer the most frequent
#   inferred scalar of the same size; other sizes stay byte arrays.
#
# The derivation bails out without a section whenever the image does
# not fit the model - most importantly when the program pushes
# pointers to small records or arrays as var parameters, which the
# 256-byte model would place on top of each other.


def _verified_code(split: Split,
                   pre_relocs: Set[int]) -> List[Insn]:
    """Pre-entry procedure-span instructions plus the main
    block, in address order: the only instruction stream
    whose bare memory operands are real data references."""
    code: List[Insn] = []
    if split.pre_entry:
        _, _, pre_insns = _pre_entry_segments(
            split.pre_entry, pre_relocs)
        inside: Set[int] = set()
        for start, end in _procedure_spans(split.pre_entry):
            inside.update(range(start, end))
        code = [i for _, insns in sorted(pre_insns.items())
                for i in insns if i.addr in inside]
    code.extend(split.body)
    code.sort(key=lambda i: i.addr)
    return code


def _data_segment_size(mz) -> int:
    """Size of the program's data segment. TP lays the
    data segment out last in the image, immediately
    before the stack segment, so the header's stack
    segment bounds it."""
    targets = mz.reloc_targets()
    if not targets:
        return 0
    return (mz.ss - max(targets)) * 16


def _is_mem_dest(ins: Insn) -> bool:
    """Memory destination: the operand list opens with
    a bracketed (or sized bracketed) address."""
    return bool(re.match(
        r"(?:word|byte) ptr \[0x[0-9a-f]+\]"
        r"|\[0x[0-9a-f]+\]", ins.op_str))


def _is_reg_store(ins: Insn) -> bool:
    return bool(re.match(
        r"(?:word ptr )?\[0x[0-9a-f]+\], "
        r"(?:ax|bx|cx|dx|si|di)$", ins.op_str))


def _native_file_io(code: List[Insn]) -> bool:
    """Whether the program performs native file I/O, which
    moves TP's program-data base from ds:0050h to
    ds:0052h: a write/read triad leaves three consecutive
    far calls, or a far call whose result is stored
    straight into a variable."""
    n = len(code)
    for i in range(n - 2):
        if (code[i].mnemonic == "lcall"
                and code[i + 1].mnemonic == "lcall"
                and code[i + 2].mnemonic == "lcall"):
            return True
    for i in range(n - 1):
        if (code[i].mnemonic == "lcall"
                and _is_reg_store(code[i + 1])):
            return True
    return False


def _collect_ds_refs(code: List[Insn]):
    """(word refs, byte refs, pointer-push sites) of the
    verified code stream. Only ds-relative bare operands
    count; ss-relative operands are frame or spill slots."""
    word_refs: Set[int] = set()
    byte_refs: Set[int] = set()
    sites: List[Tuple[int, int]] = []
    n = len(code)
    for i, ins in enumerate(code):
        text = ins.text
        if "ss:" in text:
            continue
        m = re.search(r"\[(0x[0-9a-f]+)\]", text)
        if m:
            off = int(m.group(1), 16)
            if "word ptr" in text:
                word_refs.add(off)
            elif "byte ptr" in text:
                byte_refs.add(off)
            else:
                regs = re.findall(
                    r"\b(?:ax|bx|cx|dx|si|di|bp|sp"
                    r"|al|ah|bl|bh|cl|ch|dl|dh)\b", text)
                wide = any(r[1] in "xpsi" for r in regs)
                narrow = any(r[1] in "lhb" for r in regs)
                if ins.mnemonic == "push":
                    wide, narrow = True, False
                if wide and not narrow:
                    word_refs.add(off)
                elif narrow and not wide:
                    byte_refs.add(off)
        if (ins.mnemonic == "mov"
                and text.startswith("mov di, 0x")
                and i + 2 < n
                and code[i + 1].text == "push ds"
                and code[i + 2].text == "push di"):
            sites.append(
                (int(text.split("0x")[1], 16), i))
    return word_refs, byte_refs, sites


_DS_WRITE_MEM = re.compile(
    r"^(?:mov|add|sub|adc|sbb|and|or|xor|xchg|pop)\s+"
    r"(?:word|byte|dword)?\s*ptr\s*\[(0x[0-9a-f]+)\]")
_DS_WRITE_SINGLE = re.compile(
    r"^(?:inc|dec|neg|not|shl|shr|sar|rol|ror|rcl|rcr)\s+"
    r"(?:word|byte)?\s*ptr\s*\[(0x[0-9a-f]+)\]")


def _collect_ds_writes(code: List[Insn]) -> Set[int]:
    """Data offsets a code stream writes through bare operands.

    Same stream rules as _collect_ds_refs (ds-relative bare
    operands only; ss-relative slots are frame or spill), but
    only destination-form operands count: a demoted library
    owns the bytes it writes (game DosError at ds:0C828h,
    written only by demoted Dos code), while reads prove
    nothing about ownership. Relocated operands stay out.
    """
    writes: Set[int] = set()
    for ins in code:
        if ins.reloc:
            continue
        text = ins.text
        if "ss:" in text:
            continue
        m = _DS_WRITE_MEM.match(text) or _DS_WRITE_SINGLE.match(text)
        if m:
            writes.add(int(m.group(1), 16))
    return writes


def _longint_pairs(code: List[Insn]
                   ) -> Dict[Tuple[int, int], FrozenSet[str]]:
    """Adjacent word references moving as one 32-bit value.

    Each pair maps to its evidence kinds: "push" for
    consecutive pair pushes, "load" for paired loads into
    two different registers. The layout below joins only
    load-backed pairs (see _var_layout): consecutive
    pushes also spell adjacent word arguments, so
    push-only proves nothing.
    """
    pairs: Dict[Tuple[int, int], Set[str]] = {}
    n = len(code)
    load = re.compile(
        r"^mov (ax|bx|cx|dx|si|di), "
        r"word ptr \[(0x[0-9a-f]+)\]$")
    for i in range(n - 1):
        m1 = re.match(r"^push word ptr \[(0x[0-9a-f]+)\]$",
                      code[i].text)
        if m1:
            m2 = re.match(
                r"^push word ptr \[(0x[0-9a-f]+)\]$",
                code[i + 1].text)
            if m2:
                a, b = (int(m1.group(1), 16),
                        int(m2.group(1), 16))
                if abs(a - b) == 2:
                    pairs.setdefault((min(a, b), max(a, b)),
                                     set()).add("push")
        m1 = load.match(code[i].text)
        if m1:
            m2 = load.match(code[i + 1].text)
            if m2 and m1.group(1) != m2.group(1):
                a, b = (int(m1.group(2), 16),
                        int(m2.group(2), 16))
                if abs(a - b) == 2:
                    pairs.setdefault((min(a, b), max(a, b)),
                                     set()).add("load")
    return {pair: frozenset(kinds)
            for pair, kinds in pairs.items()}


def _integer_refs(code: List[Insn]) -> Set[int]:
    """Word offsets with airtight signed use.

    Three markers: `cmp word ptr [X], <imm>` feeding a signed
    jump (a Word operand takes ja/jae/jb/jbe), `mov r16, word
    ptr [X]` feeding cwd (single 0x99 byte - int-to-long
    promotion; a Word operand takes `xor dx,dx`), and an
    `imul`/`idiv` word-memory operand. Register-fed compares
    (`cmp reg, [X]`) are skipped: the register may hold a
    converted value, so marking X would be a guess. Signed
    evidence outranks unsigned (_unsigned_word_refs): the cell
    stays Integer when both appear.
    """
    marked: Set[int] = set()
    load = re.compile(
        r"^mov (ax|bx|cx|dx|si|di), "
        r"word ptr \[(0x[0-9a-f]+)\]$")
    cmp_imm = re.compile(
        r"^cmp word ptr \[(0x[0-9a-f]+)\], "
        r"(-?(?:0x[0-9a-f]+|\d+))$")
    mul_mem = re.compile(r"^(?:imul|idiv) word ptr \[(0x[0-9a-f]+)\]$")
    n = len(code)
    for i, ins in enumerate(code):
        if ins.raw == b"\x99" and i > 0:
            m = load.match(code[i - 1].text)
            if m:
                marked.add(int(m.group(2), 16))
        elif ins.mnemonic in ("jl", "jle", "jg", "jge") \
                and i > 0:
            m = cmp_imm.match(code[i - 1].text)
            if m:
                marked.add(int(m.group(1), 16))
        elif ins.mnemonic in ("imul", "idiv"):
            m = mul_mem.match(ins.text)
            if m:
                marked.add(int(m.group(1), 16))
    return marked


def _unsigned_word_refs(code: List[Insn]) -> Set[int]:
    """Word offsets with airtight unsigned use, so declared Word.

    Markers mirror _integer_refs on the unsigned side: a direct
    `cmp word ptr [X], <imm>` feeding ja/jae/jb/jbe (the original
    compiler never emits those for an Integer operand), a load
    feeding `xor dx, dx` (zero extension - a Word takes it, an
    Integer takes cwd), and a `mul`/`div` word-memory operand.
    Integer is the default: a reference with no unsigned marker
    declares Integer even when its uses are equality or stores.
    """
    marked: Set[int] = set()
    load = re.compile(
        r"^mov (ax|bx|cx|dx|si|di), "
        r"word ptr \[(0x[0-9a-f]+)\]$")
    cmp_imm = re.compile(
        r"^cmp word ptr \[(0x[0-9a-f]+)\], "
        r"(-?(?:0x[0-9a-f]+|\d+))$")
    mul_mem = re.compile(r"^(?:mul|div) word ptr \[(0x[0-9a-f]+)\]$")
    n = len(code)
    for i, ins in enumerate(code):
        if ins.mnemonic == "xor" and ins.text == "xor dx, dx" \
                and i > 0:
            m = load.match(code[i - 1].text)
            if m:
                marked.add(int(m.group(2), 16))
        elif ins.mnemonic in ("ja", "jae", "jb", "jbe") \
                and i > 0 and not ins.reloc:
            m = cmp_imm.match(code[i - 1].text)
            if m:
                marked.add(int(m.group(1), 16))
        elif ins.mnemonic in ("mul", "div"):
            m = mul_mem.match(ins.text)
            if m:
                marked.add(int(m.group(1), 16))
    return marked


def _site_is_string(code: List[Insn], i: int) -> bool:
    """Whether the pointer pushed at code index i names a
    string (a value or a destination) rather than a
    file: a jump right after the consuming call is a
    compare, and a second pointer pushed inside the
    statement makes this one a value or destination."""
    n = len(code)
    for j in range(i - 1, max(-1, i - 13), -1):
        if (code[j].mnemonic == "lcall"
                or code[j].text.startswith("j")
                or _is_mem_dest(code[j])):
            break
        if (code[j].text in ("push ds", "push cs")
                and j + 1 < n
                and code[j + 1].mnemonic == "push"):
            return True
    k = i + 3
    while k < n and k <= i + 48:
        if code[k].mnemonic == "lcall":
            break
        if code[k].text.startswith("j"):
            return False
        k += 1
    else:
        return False
    follow = code[k + 1] if k + 1 < n else None
    if follow is None:
        return False
    if follow.text.startswith("j"):
        return True               # compare result
    if _is_reg_store(follow):
        return False              # Read/FilePos result
    if code[k].mnemonic == "lcall" and k - 2 > i + 2 \
            and code[k - 2].text == "xor ax, ax" \
            and code[k - 1].text == "push ax" \
            and any(ins.mnemonic == "push"
                    for ins in code[i + 3:k - 2]):
        # A default-width word as the last argument marks a
        # Write arm (file), not a value statement: Delete and
        # Insert take no widths, while every text_write_*
        # arm pushes one (probes W5/WWIDE) after its value
        # (a cs/ss literal pointer, a char, or a long).
        return False
    if follow.mnemonic == "lcall":
        return False              # file operation
    if ((follow.mnemonic == "mov"
            and follow.text.startswith("mov di, 0x"))
            or follow.mnemonic == "push"):
        return False              # first pointer of a
                                  # multi-value write
    for j in range(i + 3, k):
        # the statement ended at the call: classify
        # by what followed the pushed pointer itself
        if (code[j].text == "push cs"
                and j + 1 < n
                and code[j + 1].mnemonic == "push"):
            return False              # Assign(f, name)
        if (code[j].text == "push ds"
                and j + 1 < n
                and code[j + 1].mnemonic == "push"):
            return True               # second pointer
        if code[j].mnemonic == "push":
            return True               # word values
    return False                      # sole pointer


def _classify_256(code: List[Insn],
                  sites: List[Tuple[int, int]]) -> Set[int]:
    """Offsets of the pointer-pushed 256-byte variables
    that are strings; the rest are Text files."""
    strings: Set[int] = set()
    for off, i in sites:
        if _site_is_string(code, i):
            strings.add(off)
    return strings


def _shortstring_cmps(code: List[Insn],
                      sites: List[Tuple[int, int]]) -> Set[int]:
    """Offsets compared as strings against code literals.

    A pushed ds pointer matched before its call by a pushed cs
    pointer, consumed by a far call whose result feeds a
    conditional jump, is a StrEqual comparison (probe scope:
    the B5B helper takes two far pointers and returns flags
    consumed by a bare jcc): the ds side names a string even
    when neighbouring references withdraw its 256-byte claim
    (see _var_layout). The runtime capacity is unobservable
    (BSS), so _var_layout bounds it by the next reference.
    """
    found: Set[int] = set()
    n = len(code)
    for off, i in sites:
        if i + 7 >= n:
            continue
        window = code[i:i + 8]
        if window[0].mnemonic != "mov" or window[1].text != "push ds" \
                or window[2].text != "push di" \
                or window[3].mnemonic != "mov" \
                or window[4].text != "push cs" \
                or window[5].text != "push di":
            continue
        if any(ins.reloc for ins in window[:6]):
            continue
        call, after = window[6], window[7]
        if call.mnemonic != "lcall" or call.far_call is None:
            continue
        if after.text == "jmp" or not after.text.startswith("j"):
            continue
        found.add(off)
    return found


def _safe_byte_refs(code: List[Insn]) -> Set[int]:
    """Byte offsets referenced only by compare and plain mov shapes.

    The ShortInt reading is prove-verified only where a cast was
    the decoration: compares (any form), value loads into al/ax,
    stores of al, and immediate stores (probes SCAST covers the
    signed compare, equality, Write, Read and assign lowerings).
    Any other shape - byte arithmetic, mul/div inputs, inc/dec -
    keeps the cell's run on the Byte reading, cast and all, so
    no unprobed family changes bytes.
    """
    safe: Set[int] = set()
    unsafe: Set[int] = set()
    for ins in code:
        if "byte ptr [" not in ins.text:
            continue
        m = re.search(r"\[(0x[0-9a-f]+)\]", ins.text)
        if m is None:
            continue
        off = int(m.group(1), 16)
        ok = False
        if ins.mnemonic == "cmp":
            ok = True
        elif ins.mnemonic == "mov":
            if re.fullmatch(r"mov (al|ax), byte ptr \[0x[0-9a-f]+\]",
                            ins.text):
                ok = True
            elif re.fullmatch(
                    r"mov byte ptr \[0x[0-9a-f]+\], "
                    r"(al|0x[0-9a-f]+|-?\d+)", ins.text):
                ok = True
        (safe if ok else unsafe).add(off)
    return safe - unsafe


def _signed_byte_refs(code: List[Insn]) -> Set[int]:
    """Byte offsets compared through signed jumps.

    `cmp byte ptr [off], imm` directly followed by jg/jge/jl/jle
    proves the cell is signed: TPC never emits signed jumps for a
    Byte operand (probes BYTECMP in probes/py/condidiom_probe.py),
    so a run whose cells carry such evidence is a ShortInt run
    (probe SCAST: every casted use compiles byte-identically with
    ShortInt elements and no cast). Other compare shapes stay
    unproven and keep the Byte reading.
    """
    out: Set[int] = set()
    for i, ins in enumerate(code):
        if ins.mnemonic != "cmp" or "byte ptr [" not in ins.text \
                or i + 1 >= len(code):
            continue
        m = re.search(r"\[(0x[0-9a-f]+)\]", ins.text)
        if m is None:
            continue
        nxt = code[i + 1]
        if nxt.mnemonic in ("jg", "jge", "jl", "jle") and not nxt.reloc:
            out.add(int(m.group(1), 16))
    return out



def _var_layout(base: int, data_size: int,
                word_refs: Set[int], byte_refs: Set[int],
                push_offs: Set[int],
                longints: Dict[Tuple[int, int], FrozenSet[str]],
                strings: Set[int],
                word_cells: Set[int],
                shortstrings: Set[int] = frozenset(),
                short_cells: Set[int] = frozenset(),
                extra_bytes: Set[int] = frozenset(),
                elements: Set[int] = frozenset(),
                caps: Optional[Dict[int, int]] = None,
                foreign_refs: Set[int] = frozenset()):
    """Ordered (kind, offset, size) declarations, or None
    when the references do not fit the variable model.

    A 256-byte claim stands only when no other data
    reference falls inside its 256 bytes: packed
    programs push addresses of short strings and byte
    variables one byte apart, and none of those is an
    isolated 256-byte block. Conflicting claims are
    withdrawn - their addresses stay modeled through
    the word/byte refs - instead of failing the whole
    model, so one dense cluster cannot starve every
    converter. Programs with isolated blocks (no
    conflicts) model exactly as before. A withdrawn
    address with StrEqual-compare evidence (see
    _shortstring_cmps) still claims a short string,
    bounded by the next reference: the runtime capacity
    is unobservable, and range checks are off, so any
    fitting bound lays out identically.

    `elements` are offsets every access of which is a byte load,
    store or compare (see _element_refs): inside a string with
    string evidence they are element accesses (`S[i]`, `S[0]`),
    which compile to exactly those byte forms (probes SE1..SE12
    in probes/py/strelem_probe.py), so they neither withdraw a
    claim nor bound an extent (`foreign_refs`, the other code
    streams' data references, bound such a claim instead). `caps` maps a string to the maxlen
    its bounded copies and ReadLns use (its declared capacity,
    see str_const_assign): a capacity that fits the extent sizes
    the declaration, the rest of the extent staying filler (TPC
    word-aligns the next variable either way).
    """
    vars_: Dict[int, Tuple[str, int]] = {}
    refs = word_refs | byte_refs | push_offs
    caps = caps or {}
    evidenced = set(strings) | set(shortstrings) | set(caps)

    relaxed = (refs | set(foreign_refs)) \
        - (set(elements) - push_offs - word_refs)

    def first_ref(off: int, pool: Set[int]) -> int:
        return min([ref - off for ref in pool if ref > off]
                   + [data_size - off, 256])

    def bounding(off: int, extent: int) -> Set[int]:
        # The references that end a string at `off`. A claim the
        # main references already allow keeps them (unchanged
        # layouts). Otherwise, for a string-evidenced claim,
        # element accesses inside do not end it, but then the
        # other streams' references (the units') bound it too -
        # the main code alone does not see every object the
        # extent might swallow.
        if off in evidenced and first_ref(off, refs) < extent:
            return relaxed
        return refs

    def sized(off: int, extent: int) -> int:
        cap = caps.get(off)
        if cap is None:
            return extent
        size = 256 if cap == 0xFF else cap + 1
        return size if size <= extent else extent

    for off in push_offs:
        if not base <= off < data_size \
                or off + 256 > data_size:
            continue                # not an isolated block;
        if any(off < ref < off + 256 for ref in bounding(off, 256)):
            continue                # packed small variables
        is_string = off in strings or caps.get(off) == 0xFF
        vars_[off] = ("string" if is_string else "text", 256)
    for off in sorted(shortstrings | {o for o in caps
                                      if o in push_offs}):
        if off in vars_ or not base <= off < data_size:
            continue
        want = caps.get(off)
        want = 256 if want in (None, 0xFF) else want + 1
        extent = first_ref(off, bounding(off, want))
        if extent < 2:
            continue                # a byte overlap owns
                                    # the address instead
        if any(lo < off + extent and off < lo + size
               for lo, (_, size) in vars_.items()):
            continue                # keep the wider claim
        vars_[off] = ("string", sized(off, extent))
    for (lo, _hi), mine in longints.items():
        if not base <= lo < data_size \
                or lo + 4 > data_size:
            continue
        if any(lo < ref < lo + 4 and ref != lo + 2
               for ref in refs):
            continue
        rivals = [lo2 for (lo2, _), kinds in longints.items()
                  if lo2 != lo and lo2 < lo + 4 and lo < lo2 + 4]
        if "load" not in mine:
            continue                # consecutive pushes also
                                    # spell adjacent word arguments
                                    # (an analyzed site: a seven-push
                                    # call-arg chain, and the program
                                    # reads one half widened through
                                    # cwd - an Integer use no LongInt
                                    # reproduces), so push-only proves
                                    # nothing; only a load-backed pair
                                    # joins
        if any("load" in longints[(lo2, lo2 + 2)]
               for lo2 in rivals
               if (lo2, lo2 + 2) in longints):
            continue                # two load-backed pairs share
                                    # a half: genuinely ambiguous,
                                    # both stay words
        vars_[lo] = ("longint", 4)
    covered: Set[int] = set()
    for off, (_, size) in vars_.items():
        covered.update(range(off, off + size))
    cand = [off for off in word_refs
            if base <= off < data_size
            and off not in covered]
    # Standalone Word variables are word-aligned, but packed
    # record fields are not (probes/py/oddword_probe.py): a
    # word access at an odd offset is an aggregate member,
    # never a Word cell - its two bytes join the byte
    # evidence so a later record carve can name the
    # aggregate, instead of vetoing the whole model (one
    # such field starved every converter downstream).
    # A genuine overlap with an even word cell still fails
    # the tiling check below.
    odd_words = {off for off in cand if off % 2}
    cand = [off for off in cand if not off % 2]
    words = sorted(cand)
    pure = sorted(off for off in byte_refs
                  | {b for off in odd_words for b in (off, off + 1)}
                  if base <= off < data_size
                  and off not in covered
                  and off not in words
                  and off - 1 not in words)
    arrays: List[List[int]] = []     # [start, end) runs
    for off in pure:
        if arrays and off - arrays[-1][1] <= 1:
            arrays[-1][1] = off + 1
        else:
            arrays.append([off, off + 1])
    spans = [(off, size, kind)
             for off, (kind, size) in vars_.items()]
    spans += [(off, 2, "word") for off in words
              if off in word_cells]
    spans += [(off, 2, "integer") for off in words
              if off not in word_cells]
    for start, end in arrays:
        if _SCALAR_BYTES and end - start <= _SCALAR_RUN_MAX:
            # Scalar mode names only byte cells something references
            # (main or unit side); an unclaimed hole between two
            # scalars stays filler instead of minting a B cell.
            claimed = set(pure) | extra_bytes
            spans += [(off, 1,
                       "shortint" if off in short_cells else "byte")
                      for off in range(start, end) if off in claimed]
        else:
            spans.append((start, end - start,
                          "shbytes" if any(o in short_cells
                                           for o in range(start, end))
                          else "bytes"))
    spans.sort()
    items: List[Tuple[str, int, int]] = []
    pos = base
    for off, size, kind in spans:
        if off < pos:
            return None              # overlapping variables
        if off > pos:
            items.append(("filler", pos, off - pos))
        items.append((kind, off, size))
        pos = off + size
    # Merge unreferenced-adjacent byte runs: a filler holding
    # no reference joins neighbouring byte runs into one maximal
    # run, so no lone filler byte (which pads under TPC, see the
    # triple/chain probes in probes/py/*probe.py) precedes an
    # array. Multi-byte runs take their exact size anywhere and
    # 1-byte runs pack, so only alignment of words/strings (even
    # enforced) and odd-start multi-byte arrays (rebased below)
    # can still drift the cursor. A run abutting a real variable
    # keeps its measured size (the shift is accepted, as before).
    refs = word_refs | byte_refs | push_offs
    merged: List[Tuple[str, int, int]] = []
    for kind, off, size in items:
        if kind == "filler" and merged \
                and merged[-1][0] in ("bytes", "shbytes") \
                and merged[-1][1] + merged[-1][2] == off \
                and not any(off <= ref < off + size for ref in refs):
            prev_kind, prev_off, prev_size = merged[-1]
            merged[-1] = (prev_kind, prev_off, prev_size + size)
            continue
        if kind in ("bytes", "shbytes") and merged \
                and merged[-1][0] in ("bytes", "shbytes") \
                and merged[-1][1] + merged[-1][2] == off:
            # Adjacent byte runs join (the filler between them,
            # if any, already merged above): one run, one base.
            prev_kind, prev_off, prev_size = merged[-1]
            merged[-1] = (prev_kind, prev_off, prev_size + size)
            continue
        merged.append((kind, off, size))
    items = merged
    # An odd-start multi-byte array aligns under TPC (probe
    # oddarray); rebase it onto its filler neighbour so it
    # lands even with every offset intact.
    pos = 0
    while pos < len(items):
        kind, off, size = items[pos]
        if kind in ("bytes", "shbytes") and size > 1 and off % 2 \
                and pos > 0 \
                and items[pos - 1][0] == "filler" \
                and items[pos - 1][1] + items[pos - 1][2] == off:
            _, f_off, f_size = items[pos - 1]
            items[pos] = (kind, off - 1, size + 1)
            if f_size > 1:
                items[pos - 1] = ("filler", f_off, f_size - 1)
            else:
                del items[pos - 1]
                pos -= 1
        pos += 1
    return items


def _emit_var_section(
        items: List[Tuple[str, int, int]]) -> str:
    common_types = gap_filler_types(items)
    possibly_padding = padding_filler_offsets(items)
    lines = ["var"]
    if _COMMENTS:
        lines += [
            "  { Synthetic globals reproduce the original data-segment layout;",
            "    names encode original ds offsets. TPC 7.0 starts",
            "    data at ds:0052h with file I/O and ds:0050h otherwise.",
            "    F names mark unreferenced gaps; their types are layout-only",
            "    placeholders, not recovered declarations. }",
        ]
    def note(text: str) -> str:
        return f" {text}" if _COMMENTS else ""

    for kind, off, size in items:
        if kind == "filler":
            # TPC word-aligns every multi-byte global. An odd-start
            # gap must therefore open with one scalar byte and keep
            # the rest in a byte array at the following even offset;
            # the two declarations tile the gap exactly, so every
            # later declaration keeps its measured offset.
            suffix = "; possibly padding" if off in possibly_padding else ""
            if size > 1 and off % 2:
                lines.append(
                    f"  F{off:04X}: {gap_filler_type(1, items)};"
                    + note(f"{{ unreferenced gap at ds:{off:04X}h"
                           f"{suffix} }}"))
                rest = size - 1
                lines.append(f"  F{off + 1:04X}: "
                             f"array[0..{rest - 1}] of Byte;")
                continue
            type_name = common_types.get(size) or gap_filler_type(size)
            if type_name is None:
                type_name = f"array[0..{size - 1}] of Byte"
            lines.append(f"  F{off:04X}: {type_name};"
                         + note(f"{{ unreferenced gap at ds:{off:04X}h"
                                f"{suffix} }}"))
        elif kind == "word":
            lines.append(f"  G{off:04X}: Word;" + note(f"{{ ds:{off:04X}h }}"))
        elif kind == "pad":
            lines.append(f"  P{off:04X}: Word;"
                         + note("{ pads TPC's ds:0050h base to"
                                " ds:0052h when no transfer is visible }"))
        elif kind == "integer":
            lines.append(f"  G{off:04X}: Integer;"
                         + note(f"{{ ds:{off:04X}h }}"))
        elif kind == "longint":
            lines.append(f"  G{off:04X}: LongInt;"
                         + note(f"{{ ds:{off:04X}h }}"))
        elif kind == "string":
            if size == 256:
                lines.append(f"  G{off:04X}: string;"
                             + note(f"{{ ds:{off:04X}h }}"))
            else:
                # Compare-evidenced short string (see
                # _shortstring_cmps): capacity bounds the
                # next reference, since the runtime
                # content is unobservable.
                lines.append(f"  G{off:04X}: string[{size - 1}];"
                             + note(f"{{ ds:{off:04X}h }}"))
        elif kind == "text":
            lines.append(f"  G{off:04X}: Text;"
                         + note(f"{{ ds:{off:04X}h }}"))
        elif kind == "shbytes":
            lines.append(f"  B{off:04X}: array[0..{size - 1}] of ShortInt;"
                         + note(f"{{ ds:{off:04X}h }}"))
        elif kind in ("byte", "shortint"):
            type_name = "ShortInt" if kind == "shortint" else "Byte"
            lines.append(f"  B{off:04X}: {type_name};"
                         + note(f"{{ ds:{off:04X}h }}"))
        else:
            lines.append(f"  B{off:04X}: array[0..{size - 1}] of Byte;"
                         + note(f"{{ ds:{off:04X}h }}"))
    return "\n".join(lines) + "\n"


_FILLER_DECL = re.compile(r"^\s*F([0-9A-F]{4}):")


def _drop_filler_lines(text: str, offsets: Set[int]) -> str:
    """Remove the F declarations at `offsets` from reconstructed text.

    Used only for fillers that `padding_filler_offsets` proved are
    TPC's own alignment padding: with no asm pinning the bytes, the
    compiler regenerates them before the next even-aligned item.
    """
    if not offsets:
        return text
    kept = [line for line in text.splitlines()
            if not (m := _FILLER_DECL.match(line))
            or int(m.group(1), 16) not in offsets]
    return "\n".join(kept) + ("\n" if text.endswith("\n") else "")


def drop_padding_from_sources(
        files: Dict[str, Union[str, bytes]],
        blocks: Sequence[Sequence[Tuple[str, int, int]]]
        ) -> Dict[str, Union[str, bytes]]:
    """Drop exact alignment fillers from a fully-Pascal source bundle.

    Applies only when every emitted `.PAS` file has no asm block
    (`code_ratio` asm count zero) and `[output] drop_padding` is
    on. `blocks` are the declaration ranges exactly as emitted (the
    main's below-cut extract and each unit's carved block); the
    one-byte fillers that are TPC's own alignment padding are
    removed, so a byte-perfect link must be re-established by the
    caller's compile gate. Non-Pascal files pass through.
    """
    if not _DROP_PADDING:
        return files
    for name, value in files.items():
        if name.upper().endswith(".PAS") \
                and (not isinstance(value, str)
                     or code_ratio(value)[1]):
            return files
    offsets: Set[int] = set()
    for block in blocks:
        offsets |= padding_filler_offsets(block)
    if not offsets:
        return files
    return {name: (_drop_filler_lines(value, offsets)
                   if name.upper().endswith(".PAS")
                   and isinstance(value, str) else value)
            for name, value in files.items()}


def _byte_kind_weights(code: List[Insn]) -> Dict[int, Tuple[int, int, int]]:
    """Per-cell (signed compares, unsigned compares, cbw uses).

    The declaration kind of a scalar byte cell is unobservable in
    the compiled bytes: every use has a kind-neutral spelling
    (probes cellkind_probe.py: `Byte(cell)` equals a Byte cell's
    unsigned compare, bare ShortInt equals the casted forms for
    Random arguments, byte-vs-Integer compares, RMW stores and
    equality). So the kind is chosen to minimize casts: signed
    compares and cbw-widened uses prefer ShortInt, unsigned
    compares prefer Byte; ties and cells with no signedness
    evidence stay ShortInt (the default reading).
    """
    weights: Dict[int, List[int]] = {}
    for i, ins in enumerate(code):
        if "byte ptr [" not in ins.text:
            continue
        m = re.search(r"\[(0x[0-9a-f]+)\]", ins.text)
        if m is None:
            continue
        off = int(m.group(1), 16)
        w = weights.setdefault(off, [0, 0, 0])
        nxt = code[i + 1] if i + 1 < len(code) else None
        if ins.mnemonic == "cmp" and nxt is not None \
                and not nxt.reloc:
            if nxt.mnemonic in ("jg", "jge", "jl", "jle"):
                w[0] += 1
            elif nxt.mnemonic in ("ja", "jae", "jb", "jbe"):
                w[1] += 1
        elif ins.mnemonic == "mov" and nxt is not None \
                and re.fullmatch(
                    r"mov (al|ax), byte ptr \[0x[0-9a-f]+\]",
                    ins.text) and nxt.raw in (b"\x98",):
            w[2] += 1
    return {off: tuple(w) for off, w in weights.items()}


def _element_refs(streams: Sequence[Sequence[Insn]]) -> Set[int]:
    """Data offsets every access of which is a byte-sized element form.

    The forms `S[i]` and `S[0]` compile to (probes SE1..SE12 in
    probes/py/strelem_probe.py): byte compares, byte loads into
    al/ax, and stores of al or an immediate - the same shapes
    _safe_byte_refs accepts - plus inc/dec byte, which is what
    `Inc(S[i])`/`Dec(S[i])` compile to (probes/py/
    streleminc_probe.py). An offset with any other access (a
    word access, arithmetic, an address push) is not one.
    """
    safe: Set[int] = set()
    unsafe: Set[int] = set()
    for code in streams:
        for ins in code:
            if "ss:" in ins.text:
                continue
            m = re.search(r"\[(0x[0-9a-f]+)\]", ins.text)
            if m is None:
                continue
            off = int(m.group(1), 16)
            ok = "byte ptr [" in ins.text and (
                ins.mnemonic in ("cmp", "inc", "dec")
                or re.fullmatch(r"mov (al|ax), byte ptr \[0x[0-9a-f]+\]",
                                ins.text) is not None
                or re.fullmatch(r"mov byte ptr \[0x[0-9a-f]+\], "
                                r"(al|0x[0-9a-f]+|-?\d+)", ins.text)
                is not None)
            (safe if ok else unsafe).add(off)
    return safe - unsafe


def _string_caps(data: bytes, streams: Sequence[Sequence[Insn]]
                 ) -> Dict[int, int]:
    """String maxlen per data offset from bounded copies and ReadLns.

    The maxlen word of `S := ...` (str_const_assign,
    lea_str_assign, str_expr_tail) and of `Str(v, s)`
    (str_num_call) and `ReadLn(f, S)` (readln_call) is the
    destination's declared capacity (0xFF for `string`).
    Two capacities for one offset drop it. Empty without
    a System segment to fingerprint.
    """
    from .helpers import shape_offsets
    art, _, system_seg, _, _ = analyse(data)
    if system_seg is None:
        return {}
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return {}
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    caps: Dict[int, int] = {}
    bad: Set[int] = set()
    for code in streams:
        code = list(code)
        for pos in range(len(code)):
            got = None
            try:
                hit = str_const_assign(code, pos, helpers)
                if hit is not None:
                    got = (hit[0], hit[2])
                else:
                    hit = readln_call(code, pos, helpers)
                    if hit is not None:
                        got = (hit[1], hit[2])
            except Exception:
                got = None
            if got is None:
                # Any bounded-copy destination's maxlen is its
                # declared capacity whatever the source kind
                # (mirrors sweep_frame_caps, which does the
                # same for lea dests): two-arm pairs, tails,
                # and Str dests. Only near (mov) dests name
                # data offsets; frame depths stay out so they
                # cannot collide with the data segment.
                try:
                    hit = lea_str_assign(code, pos, helpers)
                    if hit is not None and hit[2] == "mov":
                        got = (hit[3], hit[4])
                except Exception:
                    got = None
            if got is None:
                try:
                    hit = str_expr_tail(code, pos, helpers)
                    if hit is not None and hit[0] == "mov":
                        got = (hit[1], hit[2])
                except Exception:
                    got = None
            if got is None:
                try:
                    hit = str_num_call(code, pos, helpers)
                    if hit is not None and hit[1][0] == "mov":
                        got = (hit[1][1], hit[2])
                except Exception:
                    got = None
            if got is None:
                continue
            off, cap = got
            if caps.setdefault(off, cap) != cap:
                bad.add(off)
    return {off: cap for off, cap in caps.items() if off not in bad}


def _streq_var_operands(data: bytes, streams: Sequence[Sequence[Insn]]
                        ) -> Set[int]:
    """Data offsets pushed as str_eq compare operands.

    Both arms of a fingerprinted str_eq var-var compare are
    strings by helper contract (probe SP1 in
    probes/py/strpair_probe.py); the near (mov) sides name
    data offsets and join the bounded short-string evidence
    (see _var_layout). Frame depths and table arms stay out:
    the frame and layout models own those. Empty without a
    System segment to fingerprint.
    """
    from .helpers import shape_offsets
    art, _, system_seg, _, _ = analyse(data)
    if system_seg is None:
        return set()
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return set()
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    found: Set[int] = set()
    for code in streams:
        code = list(code)
        for pos in range(len(code)):
            try:
                got = str_pair_cmp(code, pos, helpers)
            except Exception:
                got = None
            if got is None:
                continue
            (akind, aval), (bkind, bval), _, _, _ = got
            for kind, val in ((akind, aval), (bkind, bval)):
                if kind == "mov":
                    found.add(val)
    return found


def _var_items(data: bytes, split: Split,
               pre_relocs: Set[int],
               kind_code: Sequence[Insn] = ()):
    """Ordered (kind, offset, size) declarations, or None when the
    image does not fit the variable model (see _var_layout).

    `kind_code` adds instruction streams outside the main segment
    (the bundle's unit spans) for the cell-kind evidence only: a
    unit-side compare must count toward the cell's kind, and a
    unit-side byte reference keeps that byte a named scalar instead
    of a hole, but the layout and run construction stay the main
    model's (widening the layout there re-carves the bundle and
    drops source units).
    """
    code = _verified_code(split, pre_relocs)
    if not code:
        return None
    mz = parse_mz(data)
    data_size = _data_segment_size(mz)
    if data_size <= 0:
        return None
    base = 0x52 if _native_file_io(code) else 0x50
    word_refs, byte_refs, sites = _collect_ds_refs(code)
    push_offs = {off for off, _ in sites}
    longints = _longint_pairs(code)
    strings = _classify_256(code, sites)
    signed = _integer_refs(code)
    unsigned = _unsigned_word_refs(code)
    unit_bytes: Set[int] = set()
    unit_refs: Set[int] = set()
    unit_list: List[Insn] = []
    if kind_code:
        unit_list = list(kind_code)
        unit_words, unit_bytes, unit_sites = _collect_ds_refs(unit_list)
        unit_refs = set(unit_words) | set(unit_bytes) \
            | {off for off, _ in unit_sites}
        signed |= _integer_refs(unit_list)
        unsigned |= _unsigned_word_refs(unit_list)
    word_cells = unsigned - signed
    short_cells: Set[int] = set()
    if not _CONSERVATIVE_BYTES:
        weights = _byte_kind_weights(code)
        if unit_list:
            for off, (signed_w, unsigned_w, widened) \
                    in _byte_kind_weights(unit_list).items():
                cur = weights.get(off, (0, 0, 0))
                weights[off] = (cur[0] + signed_w,
                                cur[1] + unsigned_w,
                                cur[2] + widened)
        for off, (signed_w, unsigned_w, widened) in weights.items():
            if signed_w + widened >= unsigned_w:
                short_cells.add(off)
    streams = [code] + ([unit_list] if unit_list else [])
    return _var_layout(base, data_size, word_refs,
                       byte_refs, push_offs, longints,
                       strings, word_cells,
                       _shortstring_cmps(code, sites)
                       | _streq_var_operands(data, streams),
                       short_cells, unit_bytes,
                       elements=_element_refs(streams),
                       caps=_string_caps(data, streams),
                       foreign_refs=unit_refs)


def _var_items_unit_anchored(data: bytes,
                             unit_code: Sequence[Insn]):
    """Ordered (kind, offset, size) declarations from unit refs, or None.

    Fallback when the main program references no data at all (see
    _var_items): the layout and run construction run over the unit
    spans' refs as the primary pool instead of the main model's, so
    units still decode (a main that names data keeps its own model
    - the caller gates on that). The single stream leaves
    extra_bytes and foreign_refs empty; everything downstream
    (System trim, carve, emission) reads the items generically.
    """
    unit_list = list(unit_code)
    if not unit_list:
        return None
    mz = parse_mz(data)
    data_size = _data_segment_size(mz)
    if data_size <= 0:
        return None
    base = 0x52 if _native_file_io(unit_list) else 0x50
    word_refs, byte_refs, sites = _collect_ds_refs(unit_list)
    push_offs = {off for off, _ in sites}
    longints = _longint_pairs(unit_list)
    strings = _classify_256(unit_list, sites)
    signed = _integer_refs(unit_list)
    unsigned = _unsigned_word_refs(unit_list)
    word_cells = unsigned - signed
    short_cells: Set[int] = set()
    if not _CONSERVATIVE_BYTES:
        weights = _byte_kind_weights(unit_list)
        for off, (signed_w, unsigned_w, widened) in weights.items():
            if signed_w + widened >= unsigned_w:
                short_cells.add(off)
    streams = [unit_list]
    return _var_layout(base, data_size, word_refs,
                       byte_refs, push_offs, longints,
                       strings, word_cells,
                       _shortstring_cmps(unit_list, sites)
                       | _streq_var_operands(data, streams),
                       short_cells, set(),
                       elements=_element_refs(streams),
                       caps=_string_caps(data, streams))


def _var_name_map(items, global_unit: Optional[str] = None,
                  cut: Optional[int] = None
                  ) -> Dict[int, Tuple[str, str]]:
    """Data offset -> (Pascal name, kind) for scalar variables.

    Names match `_emit_var_section` exactly (G + zero-padded hex).
    Word/integer/text/string/pointer entries serve the
    existing converters; the longint entry serves LongInt
    assignment statements, the pointer entry the
    through-pointer rows (see sweep_pointer_fields). Only
    these kinds qualify, so a C7 06 store never renders against a
    byte array; every converter additionally checks the kind
    (see _body_items), and the Text and string entries exist for
    `WriteLn` and string-assignment statements (see _plain_spans).
    Names stay resolvable for offsets the declarations skip
    (see _undeclared_data): standard files render implicitly and
    foreign data numerically, so no statement can dangle.
    """
    prefix = f"{global_unit}." if global_unit else ""
    if cut is None:
        return {off: (f"{prefix}G{off:04X}", kind)
                for kind, off, size in items
                if (kind in ("word", "integer") and size == 2)
                or (kind == "longint" and size == 4)
                or (kind == "pointer" and size == 4)
                or (kind == "table")
                or (kind == "record")
                or kind in ("text", "string")}
    # Var-carve partition: cells the main block owns (below cut)
    # render bare in main code; above the cut the bundle chooses
    # per-owner names (bare when the owner is in the main's uses,
    # qualified on the legacy single-host fallback).
    return {off: (f"{'' if off < cut else prefix}G{off:04X}", kind)
            for kind, off, size in items
            if (kind in ("word", "integer") and size == 2)
            or (kind == "longint" and size == 4)
            or (kind == "pointer" and size == 4)
            or (kind == "table")
            or (kind == "record")
            or kind in ("text", "string")}


def _byte_arrays(items, prefix: str = "",
                 cut: Optional[int] = None,
                 prefix_of: Optional[Callable[[int], str]] = None
                 ) -> Dict[int, Tuple[str, int]]:
    """Byte-array members for indexed rendering: base -> (name, size).

    Only `bytes`-kind items qualify (dense-evidence arrays, probe
    ARRSTORE in probes/py/arrstore_probe.py); `filler` gaps never
    index. Names match `_global_record` exactly (B + zero-padded
    hex, holding element 0 at the base), qualified with `prefix`
    like `_var_name_map` so cross-unit references render the same
    way scalar ones do. `cut` spells the var-carve split: cells
    below it are main-owned and render bare. `prefix_of` resolves
    the prefix per base offset (the per-owner carve; it wins over
    `prefix`/`cut`).
    """
    arrays: Dict[int, Tuple[str, int]] = {}
    for kind, off, size in items:
        if kind not in ("bytes", "shbytes"):
            continue
        if prefix_of is not None:
            owner = prefix_of(off)
        else:
            owner = "" if cut is not None and off < cut else prefix
        arrays[off] = (f"{owner}B{off:04X}", size)
    return arrays


def _byte_cell_names(items, prefix: str = "",
                     cut: Optional[int] = None,
                     prefix_of: Optional[Callable[[int], str]] = None,
                     elements: bool = True
                     ) -> Dict[int, Tuple[str, str]]:
    """Per-offset ("Bx[i]", "byte") entries for byte arrays.

    Shared cell-naming rule for the main block and unit
    models (see if_cond_text): element names without any
    model-specific decoration beyond the prefix, kind "byte"
    which no word/integer consumer honors. Callers merge with
    setdefault so scalar entries always win. `cut` spells the
    var-carve split: cells below it are main-owned and render
    bare; `prefix_of` resolves the prefix per base offset (the
    per-owner carve, wins over `prefix`/`cut`).
    """
    names: Dict[int, Tuple[str, str]] = {}
    for kind, off, size in items:
        if prefix_of is not None:
            owner = prefix_of(off)
        else:
            owner = "" if cut is not None and off < cut else prefix
        if kind in ("byte", "shortint"):
            names[off] = (f"{owner}B{off:04X}", kind)
        elif kind == "string" and elements:
            # A string's characters are byte cells too: `S[i]`
            # compiles to the byte forms (probes SE3..SE11 in
            # probes/py/strelem_probe.py), cast so the byte rows'
            # integer spellings stay valid. Only callers whose
            # names come pre-qualified take these (a prefix added
            # in front would land outside the cast).
            for i in range(1, size):
                names[off + i] = (
                    f"ShortInt({owner}G{off:04X}[{i}])", "shortint")
        elif kind in ("bytes", "shbytes"):
            for i in range(size):
                names[off + i] = (
                    f"{owner}B{off:04X}[{i}]",
                    "shortint" if kind == "shbytes" else "byte")
    return names


def _array_element(arrays: Dict[int, Tuple[str, int]], offset: int
                   ) -> Optional[Tuple[str, int]]:
    """(array name, index) holding `offset`, else None."""
    for base, (name, size) in arrays.items():
        if base <= offset < base + size:
            return name, offset - base
    return None


def _undeclared_data(data: bytes, split: Split, pre_relocs: Set[int],
                     items, app_paras, foreign_paras,
                     helpers: Dict[int, HelperShape],
                     system: Optional[Tuple[int, Optional[
                         Tuple[int, int]]]] = None,
                     demoted: FrozenSet[int] = frozenset()
                     ) -> Tuple[Set[int], Set[int],
                                List[Tuple[str, int, int]], Set[int]]:
    """Model offsets occupying no application DS bytes: skip from
    declarations.

    Two ownership rules, both evidence-first. Standard files: Text
    offsets pushed as file operands anywhere in application code
    but never Assigned nor opened (the runtime pre-opens
    Input/Output; application Texts are always Assigned - the
    assign scan covers pre-entry and every user span, and
    Reset/Rewrite targets count as opened - and only kind
    `"text"` entries drop, so string operands never qualify).
    TPC links the real pair from System, so the application
    declares nothing there.
    Foreign data: filler-model offsets referenced from library
    segments with no application reference anywhere (Crt data at
    0x68e in one analyzed binary; probe
    LINKORDER in probes/py/linkorder_probe.py owns the DGROUP
    order that puts each owner's bytes at these offsets). Only
    filler entries drop, whole-interval: anything application code
    references stays declared, so the layout can only lose bytes
    neither side owns. A demoted library owns the bytes it
    writes (game DosError at ds:0C828h, written only by
    demoted Dos code while a parked unit reads it): such
    offsets never block a foreign drop. Names stay intact
    (see _var_name_map); callers skip text entries by offset
    and filler entries by full-interval containment.

    Returns `(skip, standard, items, unblocked)`: the offsets
    to skip, the measured standard files (pushed-never-assigned
    Texts: the stride-256 pair plus lone ones, which the caller
    records for the implicit-file rendering, see
    set_standard_files), the item list, whose trailing filler
    may split so a linked library's own data suffix leaves the
    application record, and the skipped filler-span offsets a
    demoted write unblocked (kept skipped even where fillers
    otherwise stay).

    A library segment's reference counts only where that library
    actually carries data. The System unit's DGROUP block is
    measured (`_system_data_range`): its code is the stock image
    in every program, so a linear disassembly of it reaches the
    message strings it embeds, and a decode inside such a string
    can spell an out-of-block data reference - enough to suppress
    a large unowned region of the layout. `system` carries the
    paragraph and range: references outside the block cannot be
    System data, so they never withdraw a filler. Libraries
    without a measured block (a demoted Crt) keep the plain rule.
    """
    mz = parse_mz(data)
    main_refs: Set[int] = set()
    pushed: Set[int] = set()
    word_refs, byte_refs, sites = _collect_ds_refs(
        _verified_code(split, pre_relocs))
    main_refs |= word_refs | byte_refs | {off for off, _ in sites}
    pushed |= {off for off, _ in sites}
    assigned: Set[int] = set()
    assigned_direct: Set[int] = set()
    data_refs: Set[int] = set(word_refs) | set(byte_refs)
    if split.pre_entry:
        file_sites, _ = _file_sites(split.pre_entry, pre_relocs, helpers)
        assigned_direct |= {off for _, (kind, off, _, _)
                            in file_sites.items()
                            if kind in ("assign", "open")}
    assigned |= assigned_direct
    app_refs = set(main_refs)
    for para in app_paras:
        for insns in _span_insns(data, mz, para):
            word_refs, byte_refs, sites = _collect_ds_refs(insns)
            pushed |= {off for off, _ in sites}
            data_refs |= word_refs | byte_refs
            app_refs |= word_refs | byte_refs | {off for off, _ in sites}
            for pos in range(len(insns)):
                hit = assign_call(insns, pos, helpers)
                if hit is not None:
                    assigned_direct.add(hit[0])
                    assigned.add(hit[0])
                    continue
                # A Reset/Rewrite target is live application
                # state, never implicit (a Crt init opening two
                # app Texts the assign scan never sees): opened
                # files declare like assigned ones.
                opened = reset_rewrite_call(insns, pos, helpers)
                if opened is not None:
                    assigned.add(opened[0])
                    continue
                unchecked = reset_rewrite_unchecked(insns, pos,
                                                    helpers)
                if unchecked is not None:
                    assigned.add(unchecked[0])
    foreign: Set[int] = set()
    lib_writes: Set[int] = set()
    bounds = dict(mz.relocation_segment_ranges())
    measured = system[0] if system is not None else None
    measured_range = system[1] if system is not None else None
    for para in foreign_paras:
        if para not in bounds:
            continue
        end = bounds[para]
        insns = disassemble(bytes(mz.image[para * 16:end * 16]),
                            para * 16,
                            {o for s, o in mz.relocs if s == para})
        word_refs, byte_refs, sites = _collect_ds_refs(insns)
        # Linear library sweeps reach tail data: a word access at
        # an odd offset there is a misdecode (standalone Words
        # align; packed members are aggregate bytes - see the
        # oddword rule in _var_layout), and one such ref splits a
        # filler run a byte early. Byte and
        # push-site refs pack genuinely and stay.
        refs = {r for r in word_refs if not r % 2} | byte_refs \
            | {off for off, _ in sites}
        if para == measured and measured_range is not None:
            lo, hi = measured_range
            refs = {r for r in refs if lo <= r < hi}
        foreign |= refs
        if para in demoted:
            lib_writes |= _collect_ds_writes(insns)
    blockers = app_refs - lib_writes
    standard = {off for off in pushed if off not in assigned}
    # The library-open guard above would keep the runtime's own
    # pair declared, so the measured pair shape drops it anyway
    # (see _standard_pair): the linked System owns those Texts.
    texts = {off for kind, off, _ in items if kind == "text"}
    pair = _standard_pair(pushed, assigned_direct, data_refs, texts)
    standard |= pair
    # A trailing filler can end inside a linked library's data
    # block: library code references its own bytes inside the
    # filler that closes the application record. Dropping that
    # filler whole ends the record short and pulls every linked
    # block behind it down; keeping it pushes them up by the
    # library's block size. The foreign-owned suffix alone
    # leaves: the filler splits at the first library reference,
    # the application-owned prefix stays declared and the dropped
    # suffix keeps the cursor (so no gap filler re-creates it).
    clipped = list(items)
    for pos in range(len(items) - 1, -1, -1):
        kind, off, size = items[pos]
        if kind == "text" and off in standard:
            continue
        if kind != "filler":
            break
        if not any(off <= r < off + size for r in foreign) \
                or any(off <= r < off + size for r in blockers):
            break
        first = min(r for r in foreign if off <= r < off + size)
        if first <= off:
            break
        clipped[pos:pos + 1] = [(kind, off, first - off),
                                (kind, first, off + size - first)]
        break
    skip: Set[int] = set()
    unblocked: Set[int] = set()
    for kind, off, size in clipped:
        if kind == "text" and off in standard:
            skip.add(off)
        elif kind == "filler" \
                and any(off <= r < off + size for r in foreign) \
                and not any(off <= r < off + size for r in blockers):
            skip.update(range(off, off + size))
            if any(off <= r < off + size for r in app_refs):
                unblocked.update(range(off, off + size))
    standard = {off for off in standard if off in texts}
    return skip, standard, clipped, unblocked


def _span_insns(data: bytes, mz, paragraph: int) -> List[List[Insn]]:
    """Located-span instruction lists of one unit segment, in order."""
    analysis = analyse_unit(data, paragraph)
    base = paragraph * 16
    segment = bytes(mz.image[base:base + analysis.size])
    relocs = {o for s, o in mz.relocs if s == paragraph}
    out = []
    for start, end in analysis.spans:
        out.append(list(disassemble(segment[start + 3:end - 2], start + 3,
                                    {o for o in relocs
                                     if start + 3 <= o < end - 2})))
    return out


_FILE_CALL = re.compile(r"\b(read|readln|write|writeln)\s*[(;]",
                        re.IGNORECASE)
_DEAD_POOL = re.compile(r"^\s*if False then\b", re.IGNORECASE)


def _file_io_stmt(text: str) -> bool:
    """One emitted line performs a live Read/Write transfer.

    The dead literal-pooling idiom (`if False then Write(...)`)
    does not count: TPC emits no transfer for it and the base
    stays low (probes/py/database_probe.py DBF).
    """
    return bool(_FILE_CALL.search(text)) and not _DEAD_POOL.match(text)


def _visible_file_io(pre_groups: List[List[_Line]],
                      body_groups: List[List[_Line]]) -> bool:
    """Do the emitted Pascal statements transfer file data?

    TPC starts program data at ds:0052h only then; with file I/O
    hidden in asm/db it uses ds:0050h, and every named variable
    resolves 2 bytes low (numeric addresses are unaffected, which
    is why the all-asm output never noticed). Only the transfer
    statements (Read/Write) reserve the two bytes
    (probes/py/database_probe.py: a live Write/ReadLn flips the
    base in main or in a uses-unit; Assign/Reset/Rewrite and
    bare Text declarations do not). Native transfer
    statements make the base native, so the pad below is omitted
    when the converted calls are emitted.
    """
    return any(_file_io_stmt(line.text)
               for group in pre_groups + body_groups
               for line in group if line.stmt)


def visible_file_io_text(text: str) -> bool:
    """`_visible_file_io` over one rendered source text.

    BASM blocks are skipped (their lines cannot transfer);
    everything else follows the same per-line rule.
    """
    in_asm = False
    for line in text.splitlines():
        stripped = line.strip()
        if not in_asm and re.match(r"asm\b", stripped, re.IGNORECASE):
            in_asm = True
            continue
        if in_asm:
            if stripped.lower() == "end;":
                in_asm = False
            continue
        if _file_io_stmt(line):
            return True
    return False


_ASM_OPEN = re.compile(r"^\s*asm\b", re.IGNORECASE)
_ASM_CLOSE = re.compile(r"^\s*end;\s*$", re.IGNORECASE)
_ASM_END_TAIL = re.compile(r"\bend;\s*$", re.IGNORECASE)


def _code_part(line: str, in_comment: Optional[str]) -> Tuple[str, Optional[str]]:
    """Code outside `{ }`/`(* *)` comments on one line.

    Returns (code, new_in_comment): `code` keeps everything that is
    not a comment, including string contents (so a brace inside
    `'{'` never opens a comment); `in_comment` carries a
    multi-line `{` or `(*` into the next line, or None outside one.
    A `''` inside a string is one escaped quote, not a boundary.
    """
    code: List[str] = []
    in_string = False
    i = 0
    while i < len(line):
        if in_comment == "{":
            end = line.find("}", i)
            if end < 0:
                return "".join(code), "{"
            in_comment = None
            i = end + 1
            continue
        if in_comment == "(*":
            end = line.find("*)", i)
            if end < 0:
                return "".join(code), "(*"
            in_comment = None
            i = end + 2
            continue
        char = line[i]
        if in_string:
            code.append(char)
            if char == "'":
                if i + 1 < len(line) and line[i + 1] == "'":
                    code.append("'")
                    i += 2
                    continue
                in_string = False
            i += 1
            continue
        if char == "'":
            in_string = True
            code.append(char)
            i += 1
            continue
        if char == "{":
            in_comment = "{"
            i += 1
            continue
        if char == "(" and i + 1 < len(line) and line[i + 1] == "*":
            in_comment = "(*"
            i += 2
            continue
        code.append(char)
        i += 1
    return "".join(code), in_comment


def code_ratio(text: str) -> Tuple[int, int]:
    """(pascal_lines, asm_lines) in reconstructed output.

    Comments never count, anywhere: adding, removing, or changing
    them changes nothing. Each line is stripped of `{ }` and
    `(* *)` comments (string-aware, so `'{'` stays code) before
    anything else; a line left blank is ignored. Asm lines run
    from a line opening an `asm` block (a lone `asm` or an inline
    `asm ... end;`, which counts once) through the line closing
    it with `end;`. Every other remaining line - one valid Pascal
    statement each - counts as decompiled. `db` needs no rule of
    its own: it only ever occurs inside `asm` blocks, so it counts
    as asm there like any other instruction. The project goal is
    asm == 0 with byte-accuracy held (see the bundle gate); the
    per-unit numbers are emitted on every successful run.
    """
    pascal = asm = 0
    in_asm = False
    in_comment: Optional[str] = None
    for line in text.splitlines():
        code, in_comment = _code_part(line, in_comment)
        if not code.strip():
            continue
        if not in_asm and _ASM_OPEN.match(code):
            asm += 1
            in_asm = _ASM_END_TAIL.search(code) is None
            continue
        if in_asm:
            asm += 1
            if _ASM_CLOSE.match(code):
                in_asm = False
            continue
        pascal += 1
    return pascal, asm


def reconstruct(data: bytes, name: str = "PROG.EXE",
                code_units: Optional[Dict[int, Tuple[str, str]]] = None,
                far_names: Optional["SystemSymbols"] = None,
                progress: Optional[Callable[[str], None]] = None,
                unit_entries: Optional[Dict[int, Dict[int, str]]] = None,
                global_unit: Optional[str] = None,
                demoted: Optional[Dict[int, str]] = None,
                sigs: Optional[Dict[int, Dict[int, "Signature"]]] = None,
                unit_ifaces: Optional[Dict[Tuple[int, int], Tuple]] = None,
                bridge_ifaces: Optional[
                    Dict[Tuple[int, int], Tuple]] = None,
                refined_items: Optional[Sequence[Tuple[str, int, int]]] = None,
                var_carve: Optional[Tuple[int, int, Optional[str]]] = None,
                record_layouts: Optional[
                    Dict[int, Tuple[int, int,
                                    Tuple[Tuple[int, str, Optional[int]],
                                          ...]]]] = None,
                string_caps: Optional[Dict[int, int]] = None,
                table_layouts: Optional[Dict[int, Tuple[int, int, str,
                                                           Optional[int]]]] = None,
                pointer_layouts: Optional[Dict[int, Dict[int, Tuple[str,
                                                                     Optional[int]]]]] = None,
                low_tables: Optional[Dict[int, Tuple[int, int]]] = None,
                low_unit: Optional[str] = None,
                drop_padding: Optional[bool] = None,
                siblings: Optional[Dict[str, "Tpu"]] = None,
                rtl_safe: bool = True,
                ) -> str:
    """Reconstruct Pascal source for an EXE or TPU image.

    `far_names` names System segment offsets in comments (an
    explicit opt-in: the default output never depends on the
    installed toolchain). Only TP 7.0 inputs use it; the names
    come from that toolchain's System unit, so inputs built by
    another build may carry other routines at the same offsets.
    `progress`, when given, receives one short line per phase
    (analyse, groups, var, emit); the library stays silent
    without it. `demoted` maps unit paragraphs to the real
    standard-library units linked instead of their extracted
    documentation stubs. `drop_padding` overrides the config gate
    for this render; bundle mode passes False and applies the
    project-wide gate after every unit is emitted. `siblings`
    (TPU inputs only) maps unit names to parsed sibling TPUs;
    missing ones only decline the rows touching them.
    """
    art = detect(data)
    if art.kind == "tpu":
        from .tpu import reconstruct_unit
        return reconstruct_unit(data, name, siblings)
    if far_names is not None and (art.version != "7.0" or not far_names):
        far_names = None
    art, split, system_seg, _, pre_relocs = analyse(data, progress)
    prof = PROFILES[art.version]
    if progress is not None:
        progress(f"  analyse: {len(split.pre_entry)} pre-entry bytes, "
                 f"{len(split.body)} body insns")
    # The statement split (Error 124) is known before anything is written out.
    pre_groups: List[List[_Line]] = []
    body_groups: List[List[_Line]] = []
    needs_vrelax = False
    var_section: Optional[str] = None
    var_emit_items: Optional[List[Tuple[str, int, int]]] = None
    var_names: Optional[Dict[int, Tuple[str, str]]] = None
    if prof.dialect == "asm":
        var_items = _var_items(data, split, pre_relocs)
        if refined_items is not None:
            # Bundle mode: name cells from the bundle's refined
            # record even when the carve fell back to a single
            # host, or main and host disagree on a cell's shape
            # (a string claimed at 256 from main-only evidence
            # vs string[8] from bundle capacities).
            var_items = list(refined_items)
        cut: Optional[int] = None
        if var_carve is not None:
            # Bundle mode with the var-carve landed (see
            # reconstruct_bundle): the main block owns the prefix
            # below the cut and declares it plainly; unit-side
            # cells belong to their per-owner blocks (or the
            # legacy single host). Cells come from the bundle's
            # refined record so every emitter shares one model;
            # its shape must match the internal derivation.
            cut, _, _ = var_carve
            assert refined_items is not None, \
                "var_carve needs refined_items"
            var_items = list(refined_items)
            extract = [item for item in var_items
                       if item[1] < cut]
            extract_end = max((item[1] + item[2]
                               for item in extract), default=0x50)
            # The main block must tile exactly to the cut, so a
            # gap before the first unit-owned cell pads it.
            if extract_end < cut:
                extract.append(("filler", extract_end,
                                cut - extract_end))
            var_emit_items = extract
            var_section = _emit_var_section(extract)
        if var_items:
            if global_unit is None and var_carve is None:
                var_emit_items = var_items
                var_section = _emit_var_section(var_items)
            var_names = _var_name_map(var_items, global_unit, cut=cut)
        # The standard Input/Output pair is measured per run so the
        # implicit-file spellings follow this program's offsets; a
        # render with no System in view keeps the default (see
        # STANDARD_FILES, _standard_pair).
        set_standard_files(_DEFAULT_STANDARD_FILES)
        if system_seg is not None and var_items:
            from .helpers import shape_offsets
            _mz = parse_mz(data)
            _bounds = dict(_mz.relocation_segment_ranges())
            if system_seg in _bounds:
                _sys_helpers = shape_offsets(
                    _mz.image[system_seg * 16:_bounds[system_seg] * 16])
                _insns = _verified_code(split, pre_relocs)
                _word, _byte, _sites = _collect_ds_refs(_insns)
                _direct = {hit[0] for pos in range(len(_insns))
                           for hit in (assign_call(_insns, pos,
                                                   _sys_helpers),)
                           if hit is not None}
                set_standard_files(_standard_pair(
                    {off for off, _ in _sites}, _direct,
                    set(_word) | set(_byte),
                    {off for kind, off, _ in var_items
                     if kind == "text"}))
        arrays = _byte_arrays(
            var_items,
            f"{global_unit}." if global_unit else "",
            cut=cut) if var_items else {}
        if var_items:
            # Same byte-cell rule as the unit models (see
            # _byte_cell_names): names come pre-qualified here
            # since main consumers add no prefix; below the
            # carve cut they are main-owned and render bare.
            for off, entry in _byte_cell_names(
                    var_items,
                    f"{global_unit}." if global_unit else "",
                    cut=cut).items():
                var_names.setdefault(off, entry)
        if record_layouts and var_names is not None:
            # A carved string-bearing record owns its field
            # addresses. The host declares the array, so main
            # statements must name `G....[i].F....` instead of
            # the scalar cells the record superseded. Word-only
            # records keep scalar names (see
            # _carve_table_cells).
            prefix = f"{global_unit}." if global_unit else ""
            for base, layout in record_layouts.items():
                count, stride, fields = layout
                lo = getattr(layout, "lo", 0)
                if not any(kind == "string" for _, kind, _ in fields):
                    continue
                if cut is not None and base < cut:
                    continue
                for index in range(count):
                    for field_off, kind, _ in fields:
                        addr = base + index * stride + field_off
                        var_names[addr] = (
                            f"{prefix}G{base:04X}[{index + lo}]"
                            f".F{field_off:04X}", kind)
        offsets = far_names.offsets if far_names else None
        if progress is not None:
            # Group lead: _asm_groups details (items, splits,
            # pieces) follow indented under this subject.
            progress("groups:")
        pre_groups, body_groups, pre_headers, needs_vrelax = _asm_groups(
            data, code_units, offsets,
            var_names, progress,
            unit_entries, sigs,
            arrays=arrays, unit_ifaces=unit_ifaces,
            bridge_ifaces=bridge_ifaces,
            string_caps=string_caps, table_layouts=table_layouts,
            pointer_layouts=pointer_layouts,
            record_layouts=record_layouts,
            low_tables=low_tables, low_unit=low_unit,
            rtl_safe=rtl_safe)
        # Statement conversion and chunking orphan labels: drop
        # definitions no emitted line references before anything
        # reads declarations or emits text below.
        for _group in pre_groups + body_groups:
            _drop_dead_plabels(_group)
        if progress is not None:
            stmts = sum(1 for group in pre_groups + body_groups
                        for line in group if line.stmt)
            progress(f"  groups: {len(pre_groups)} pre-entry, "
                     f"{len(body_groups)} body, {stmts} statements")
        # Without a host unit (a library reconstruct() call, or a
        # bundle with no carved host) the main declares the
        # pre-entry's own cells. The bundle's main is carved against
        # the host's record (`var_carve` above), so it stays varless
        # where the units own the bytes.
        if global_unit is None and var_carve is None and var_items \
                and var_items[0][1] == 0x52 \
                and not _visible_file_io(pre_groups, body_groups):
            var_items = [("pad", 0x50, 2)] + var_items
            var_emit_items = var_items
            var_section = _emit_var_section(var_items)
        if progress is not None:
            progress(f"var: {len(var_items)} entries"
                     if var_items else "var: none")

    out: List[str] = []
    if _COMMENTS:
        out.append(f"{{ tpdecomp: reconstructed from {os.path.basename(name)} (Turbo Pascal {art.version}) }}")
    if _COMMENTS and far_names and far_names.source and far_names.sha256:
        out.append(f"{{ System routine names from {os.path.basename(far_names.source)}"
                   f" sha256:{far_names.sha256} }}")
    if _COMMENTS:
        if split.matched:
            out.append("{ dropped synthetic code: System init call, main frame (push/pop bp), "
                       "stack check, Halt epilogue }")
        else:
            out.append("{ WARNING: compiler glue pattern not recognised; whole block kept }")
        if split.pre_entry:
            if pre_groups:
                out.append("{ pre-entry code-segment bytes are emitted in the "
                           "procedure blocks below }")
            elif body_groups:
                out.append("{ pre-entry code-segment bytes are emitted at the start of the main block }")
    out.append(f"program {_pascal_ident(name)};")
    if split.g_plus:
        # A recovered fact, not a policy: the original was
        # compiled with 286 codegen (`leave` main tail, probe
        # probes/py/gplusframe_probe.py), so TPC must regenerate
        # its frames the same way (`enter`/`leave` heads/tails).
        out.append("{$G+}")
    if needs_vrelax:
        # A spliced span passes a sized actual to an open `var
        # string` slot: only `{$V-}` compiles it (probe
        # varstrrelax_probe.py), and the directive changes no
        # bytes (V3/V4 call bytes identical).
        out.append("{$V-}")
    if code_units:
        # TPC links units in reverse uses order (probe V1: reversed
        # uses link at the original paragraphs), so list them in
        # descending paragraph order to reproduce the original layout.
        # Demoted standard-library units name the real thing.
        # Merged groups share one unit name across members: list it
        # once (first, highest-paragraph occurrence keeps the
        # layout position).
        demoted = demoted or {}
        seen_uses: Set[str] = set()
        use_names: List[str] = []
        for segment in sorted(code_units, reverse=True):
            use_name = demoted.get(segment, code_units[segment][0])
            if use_name not in seen_uses:
                seen_uses.add(use_name)
                use_names.append(use_name)
        if low_tables and low_unit and low_unit not in seen_uses:
            # The main names the linked typed constants through
            # the shared data unit (see scan_pre_entry_spans).
            seen_uses.add(low_unit)
            use_names.append(low_unit)
        out.append("uses " + ", ".join(use_names) + ";")
    if pre_groups or len(body_groups) > 1:
        # One statement part cannot hold the whole code (TPC rejects it with
        # Error 124), so each piece becomes a called procedure: procedures are
        # emitted in declaration order, keeping the original byte order, and
        # the calls keep the pieces referenced so TPC emits them at all. A
        # piece the main block's own code already calls is referenced by
        # that Pascal call (see _body_items) and gets no `begin` call,
        # which keeps the main block within the original's size envelope.
        # The pre-entry pieces are one `assembler;` block per located span
        # (see _span_pieces), each carrying the const run that precedes its
        # span as db data: an `assembler;` procedure with no parameters and
        # no locals makes TPC emit exactly the asm bytes plus one appended
        # RET, no frame, so dropping the span's own final RET (see
        # _trim_piece) lets the appended byte replace it instead of shifting
        # the code that follows. A Pascal `const` would need a string-value
        # use to be emitted at all, which would cost code bytes (probe,
        # docs/analysis-log.md 2026-10-04). A spliced parameterized span
        # instead declares its recovered parameters on the wrapper
        # (see _splice_pre_entry_unit_spans headers): TPC
        # regenerates the bare frame and the callee-cleaned
        # `ret N` epilogue from the header alone. Stack checking stays off for the
        # wrappers, except plain procedures whose prologue pair
        # regenerates under the ambient `{$S+}` (probe NEARCHECK in
        # probes/py/nearcheck_probe.py): directives are transitions
        # only, since the default needs no emitting; the main block
        # turns it back on (its own startup keeps the check, matching
        # the original's entry sequence).
        #
        # A piece whose records are hoisted literals of native WriteLn
        # statements is emitted as a plain procedure instead (see
        # _plain_spans): TPC then emits the same `55 8B E5` / `5D C3`
        # frame and epilogue the original carries, which is why _mark_plain
        # drops the originals, and it hoists each literal right before the
        # procedure that uses it, where the record run sat.
        # Pascal declarations must precede procedure bodies that refer to
        # them. Previously this synthetic section followed the procedures,
        # which was harmless while all their code was assembler but made a
        # native statement's global names invisible to TPC.
        if var_section is not None:
            out.extend(var_section.splitlines())
        # Checked prologues regenerate under the ambient
        # `{$S+}` (see above): drop the pair where every checked
        # piece agrees on the helper, else keep the old shape.
        # Plain pieces already lost their frames to _mark_plain;
        # mixed pieces carry the original frame ahead of the pair
        # (TPC regenerates `55 8B E5` byte-identically per probe
        # PFRAME), so those four lines go together.
        checked: Dict[int, bool] = {}
        check_offs = set()
        framed: Dict[int, List[int]] = {}
        sized: List[int] = []
        unchecked: List[int] = []
        entered: Dict[int, int] = {}
        for index, group in enumerate(pre_groups):
            if not group or not (group[0].plain
                                 or any(line.stmt for line in group)):
                continue
            code = [pos for pos, line in enumerate(group)
                    if line.insn is not None]
            if len(code) < 2:
                continue
            first_span = next(
                (line.span for line in group if line.span is not None),
                None)
            if first_span is not None \
                    and first_span[1] - first_span[0] == 4:
                head_bytes = split.pre_entry[
                    first_span[0]:first_span[1]]
                if head_bytes[:1] == b"\xC8" and head_bytes[3] == 0:
                    # An `enter N,0` head on a begin-bound piece
                    # (a db line - it carries no insn): handled
                    # after the drops below (its locals ride a
                    # synthesized pad declaration).
                    entered[index] = int.from_bytes(
                        head_bytes[1:3], "little")
                    continue
            if group[0].plain:
                first, second = (group[code[0]], group[code[1]])
            elif len(code) >= 4 and group[code[0]].insn is not None \
                    and group[code[0]].insn.raw == b"\x55" \
                    and group[code[1]].insn is not None \
                    and group[code[1]].insn.raw == b"\x89\xE5":
                framed[index] = [code[0], code[1]]
                first, second = (group[code[2]], group[code[3]])
            else:
                continue
            if first.insn is not None and first.insn.raw == b"\x31\xC0" \
                    and second.insn is not None \
                    and len(second.insn.raw) == 5 \
                    and second.insn.far_call is not None \
                    and second.insn.far_call[0] == system_seg:
                check_offs.add(second.insn.far_call[1])
                if group[0].plain:
                    checked[index] = [code[0], code[1]]
                else:
                    checked[index] = [code[2], code[3]]
            elif not group[0].plain and index in framed \
                    and first.insn is not None \
                    and first.insn.raw[:1] == b"\xB8" \
                    and len(first.insn.raw) == 3 and not first.insn.reloc \
                    and second.insn is not None \
                    and len(second.insn.raw) == 5 \
                    and second.insn.far_call is not None \
                    and second.insn.far_call[0] == system_seg:
                sized.append(index)
            elif not group[0].plain and index in framed:
                # No check pair behind the head: an unchecked
                # begin piece. Its raw frame still doubles
                # against TPC's regenerated one (the checked
                # and sized drops above never see it), so it
                # drops with its epilogue head below.
                unchecked.append(index)
        check = next(iter(check_offs)) if len(check_offs) == 1 else None
        for index, positions in checked.items():
            if check is not None:
                drop = sorted(positions + framed.get(index, []),
                              reverse=True)
                for pos in drop:
                    del pre_groups[index][pos]
        # A checked statement piece regenerates its epilogue too:
        # TPC appends `pop bp; ret` after the body (`leave; ret`
        # under {$G+}; the piece's own RET was trimmed at the span
        # end), so a leftover original epilogue-head line would
        # double it. Drop the line only when it is the piece's
        # last spanned line and its byte is followed by the
        # trimmed RET - a plain piece already lost its epilogue
        # (see _mark_plain) and any other epilogue head is real
        # body code the appended epilogue does not cover.
        epi_heads = (b"\x5d", b"\xc9") if split.g_plus else (b"\x5d",)

        def _epi_byte(line) -> bytes:
            # The single byte a spanned line covers, from its
            # span when the line is a db degradation (a `leave`
            # line carries no insn), else its raw bytes.
            if line.span is not None \
                    and line.span[1] - line.span[0] == 1:
                return split.pre_entry[line.span[0]:line.span[1]]
            return line.insn.raw if line.insn is not None else b""

        def _entry_calls_retargetable(group, start: int) -> bool:
            # Dropping a piece's opening frame moves its entry
            # label behind TPC's regenerated frame. Near calls
            # to the entry can retarget to the piece procedure
            # itself (same E8 bytes); any other reference
            # (a jump into the frame head) keeps the drop off.
            label = f"@L{start:04X}"
            return all(f"call {label}" in line.text
                       for line in group
                       if start in (line.refs or ()))

        def _retarget_entry_calls(group, start: int,
                                  piece_name: str) -> None:
            label = f"@L{start:04X}"
            for pos, line in enumerate(group):
                if start in (line.refs or ()):
                    group[pos] = replace(
                        line, text=line.text.replace(
                            f"call {label}", f"call {piece_name}"))
            group[:] = [line for line in group
                        if line.defs != (start,)]
        if check is not None:
            for index in list(checked):
                group = pre_groups[index]
                if group and group[0].plain:
                    continue
                tail = [pos for pos, line in enumerate(group)
                        if line.span is not None]
                if len(tail) < 2:
                    continue
                line = group[tail[-1]]
                if _epi_byte(line) not in epi_heads:
                    continue
                end = line.span[1]
                if end < len(split.pre_entry) \
                        and split.pre_entry[end] == 0xC3:
                    del group[tail[-1]]
        # A sized-frame statement piece (`mov ax, N ; call check ;
        # sub sp, N` after the frame) keeps that middle explicit
        # under `{$S-}` but still gets TPC's own `55 89 E5` head and
        # `5D C3` tail (probes/py/beginframe_probe.py: a `begin`
        # body that keeps the original frame doubles both ends; the
        # same drop as the gated splice's explicit frame, probes
        # P1/P2/P3 in probes/py/epilogue_probe.py). An unchecked
        # piece doubles the same way. Both raw ends go
        # together, and only when the piece opens on its frame: a
        # record run ahead of the head would end up behind TPC's
        # frame, so such a piece keeps its bytes as they are.
        for index in sized + unchecked:
            group = pre_groups[index]
            head, mov = framed[index]
            if any(line.span is not None for line in group[:head]):
                continue
            spanned = [pos for pos, line in enumerate(group)
                       if line.span is not None]
            if len(spanned) < 2:
                continue
            last = group[spanned[-1]]
            if _epi_byte(last) not in epi_heads \
                    or last.span[1] >= len(split.pre_entry) \
                    or split.pre_entry[last.span[1]] != 0xC3:
                continue
            ends = {last.span[0]}
            if any(ends & set(line.refs or ()) for line in group):
                continue
            start = group[head].span[0] if group[head].span else None
            if start is None \
                    or not _entry_calls_retargetable(group, start):
                continue
            for pos in (spanned[-1], mov, head):
                del group[pos]
            _retarget_entry_calls(
                group, start, f"TPD_CODE_PREFIX_{index:02X}")
        # An enter-headed begin piece: TPC regenerates
        # `enter N,0` + `leave` from a locals pad sized N
        # (probes/py/gplusregen_probe.py GPG/GPH), so the raw
        # head and epilogue-head lines drop and the pad rides
        # the piece's first line as its frame. Same piece-
        # opens-on-frame and tail guards as the sized drop.
        for index, imm in entered.items():
            group = pre_groups[index]
            spanned = [pos for pos, line in enumerate(group)
                       if line.span is not None]
            if len(spanned) < 2:
                continue
            head = spanned[0]
            last = group[spanned[-1]]
            if _epi_byte(last) != b"\xc9" \
                    or last.span[1] >= len(split.pre_entry) \
                    or split.pre_entry[last.span[1]] != 0xC3:
                continue
            ends = {last.span[0]}
            if any(ends & set(line.refs or ()) for line in group):
                continue
            start = group[head].span[0]
            if not _entry_calls_retargetable(group, start):
                continue
            del group[spanned[-1]]
            del group[head]
            _retarget_entry_calls(
                group, start, f"TPD_CODE_PREFIX_{index:02X}")
            if group:
                decls = (("Frame", f"array[0..{imm - 1}] of Byte",
                          imm),) if imm else ()
                group[0] = replace(group[0], frame=(False, decls))
        # Stack checking is on by default: emit transitions only.
        state = True
        located_spans: List[Tuple[int, int]] = []
        for start, end in _procedure_spans(split.pre_entry):
            if not located_spans or start >= located_spans[-1][1]:
                located_spans.append((start, end))
        # Parameterized wrappers: at most one group per span may
        # carry the header (a split piece would otherwise declare
        # the parameters twice); the group holding the span's
        # smallest offset wins, matching the piece the splice
        # validated whole.
        header_of: Dict[int, str] = {}
        if pre_headers:
            claimants: Dict[int, List[int]] = {}
            for index, group in enumerate(pre_groups):
                inside = {s for (s, e) in located_spans
                          if any(line.span is not None
                                 and s <= line.span[0] < e
                                 for line in group)}
                if len(inside) == 1:
                    sole = next(iter(inside))
                    if sole in pre_headers:
                        claimants.setdefault(sole, []).append(index)
            for span, indices in claimants.items():
                first = min(indices, key=lambda i: min(
                    line.span[0] for line in pre_groups[i]
                    if line.span is not None))
                header_of[first] = pre_headers[span]
        for index, group in enumerate(pre_groups):
            frame = next((line.frame for line in group
                          if line.frame is not None), None)
            needs = check is not None and index in checked
            if frame is not None:
                # A whole-shell splice: TPC rebuilds the check
                # pair under {$S+} (probe NFVAL/NFSOFF).
                needs = frame[0]
            if needs != state:
                out.append("{$S+}" if needs else "{$S-}")
                state = needs
            decl, funct = header_of.get(index, ("", None))
            if funct in ("Word", "Boolean"):
                out.append(f"function TPD_CODE_PREFIX_{index:02X}"
                           f"{decl}: {funct};")
            else:
                out.append(
                    f"procedure TPD_CODE_PREFIX_{index:02X}{decl};")
            if frame is not None and frame[1]:
                out.append("var")
                out.extend(f"  {name}: {type_text};"
                           for name, type_text, _ in frame[1])
            if group and (group[0].plain or frame is not None
                          or any(line.stmt for line in group)):
                decl = _procedure_labels([group])
                if decl:
                    out.extend(_label_decl(decl))
                out.append("begin")
                out.extend(_asm_block(group, "  "))
                out.append("end;")
                continue
            out.append("assembler;")
            # A single `end;` closes the asm block and completes
            # the `assembler;` procedure (a second one is Error 36).
            out.extend(_asm_block(group, ""))
        for index, group in enumerate(body_groups
                                      if len(body_groups) > 1 else []):
            if state:
                out.append("{$S-}")
                state = False
            out.append(f"procedure _C{index};")
            decl = _procedure_labels([group])
            if decl:
                out.extend(_label_decl(decl))
            out.append("begin")
            out.extend(_asm_block(group, "  "))
            out.append("end;")
        # The main block regenerates under the original's own
        # stack-check state (7.0 only - 5.5 mains never carry a
        # check): an unchecked original must not grow the pair.
        main_state = split.stack_check \
            if split.matched and prof.stack_check else True
        if state != main_state:
            out.append("{$S+}" if main_state else "{$S-}")
            state = main_state
    elif var_section is not None:
        out.extend(var_section.splitlines())
    # The main block inlines the single body group whenever there is
    # one (beside the piece calls, or alone); its Pascal labels need
    # declaring here. Multiple body groups become _C procedures with
    # their own declarations above.
    if len(body_groups) == 1:
        decl = _procedure_labels([body_groups[0]])
        if decl:
            out.extend(_label_decl(decl))
    if not (pre_groups or len(body_groups) > 1) \
            and split.matched and prof.stack_check \
            and not split.stack_check:
        # No piece section above carried the $S transitions:
        # state the original's unchecked main directly.
        out.append("{$S-}")
    out.append("begin")
    if pre_groups or len(body_groups) > 1:
        # A piece the body already calls (see _body_items) needs no
        # call here. Body _C splits grow the main segment past the
        # original's size envelope, so following paragraphs move;
        # the bundle gate maps them by unit name instead of identity
        # (see docs/analysis-log.md 2026-10-04 and 2026-10-08).
        called = {line.call_to for group in body_groups
                  for line in group if line.call_to is not None}
        # Cross-piece calls become assembler text (`call
        # TPD_CODE_PREFIX_NN[ + Kh]`, see _tpd_piece_call): those
        # keep the piece emitted too, so the start-of-begin call is
        # only for the pieces nothing names at all. A piece's own
        # procedure header carries the name, so only the groups'
        # lines count here.
        for group in pre_groups + body_groups:
            for line in group:
                for hit in re.finditer(r"TPD_CODE_PREFIX_([0-9A-F]{2})",
                                       line.text):
                    called.add(int(hit.group(1), 16))
        # TPC drops a procedure that nothing calls (probe KEEP), so
        # these calls keep the pieces the body never names emitted at
        # all. A call must land on the piece's code, not on the const
        # run the procedure starts with, so each names the span start
        # the piece carries, offset from the piece's own entry.
        span_starts = [start for start, _ in _procedure_spans(split.pre_entry)]
        for index, group in enumerate(pre_groups):
            if index in called:
                continue
            if index in header_of:
                # A parameterized wrapper takes arguments: its
                # cross-piece callers name it in BASM (see
                # _convert_cross_chunk) and Pascal callers carry
                # the arguments, so either way it stays emitted;
                # a bare begin call could not compile (Error 88)
                # for lack of arguments.
                continue
            spans = [line.span for line in group if line.span is not None]
            if not spans:
                continue
            start = min(s0 for s0, _ in spans)
            end = max(e for _, e in spans)
            inside = [s for s in span_starts if start <= s < end]
            target = min(inside) if inside else start
            offset = target - start
            text = f"  TPD_CODE_PREFIX_{index:02X};"
            if offset:
                hexs = f"{offset:X}"
                hexs = "0" + hexs if hexs[0] in "ABCDEF" else hexs
                text = (f"  asm call TPD_CODE_PREFIX_{index:02X} "
                        f"+ {hexs}h end;")
            out.append(text)
        if len(body_groups) > 1:
            out.extend(f"  _C{index};" for index in range(len(body_groups)))
        elif body_groups:
            out.extend(_asm_block(body_groups[0], "  "))
    elif prof.dialect == "asm" and body_groups:
        out.extend(_asm_block(body_groups[0], "  "))
    elif prof.dialect != "asm":
        if split.pre_entry:
            out.extend(render_data_inline(split.pre_entry, "  "))
        if split.body:
            out.extend(render_inline(split.body, "  "))
    out.append("end.")
    if progress is not None:
        progress(f"emit: {len(out)} lines")
    if prof.dialect == "asm":
        # Main-level then-goto peephole (shared with units):
        # collapse fused single-jump then-blocks the splitter
        # left standing. Or-chain headers cannot occur here
        # unlisted (multi-line ones never match a head slot,
        # single-line ones carry ") or ("), so no set is
        # needed; the bundle gate holds the bytes.
        _goto_peephole(out, set())
    text, _, _ = reindent_plan("\n".join(out) + "\n", 127)
    if (_DROP_PADDING if drop_padding is None else drop_padding) \
            and var_emit_items and code_ratio(text)[1] == 0:
        text = _drop_filler_lines(
            text, padding_filler_offsets(var_emit_items))
    return text
