"""Reindent under-indented lines in emitted Pascal.

Whitespace only. This never adds, removes, or reorders a line, so
compiled bytes are untouched (TPC ignores leading whitespace
outside the 127-column Error 11 limit, probe LL in
probes/py/linelen_probe.py) - and it never dedents, so
hand-placed alignment the structural model cannot see (indented
`WriteLn` continuations from `_fold_call`, wrapped `label`
declarations) survives untouched.

The rule is one line of reasoning: a line's correct indent is two spaces per
enclosing block, and this tool only ever *increases* indentation. Anything
already at or below its correct indent is left exactly as it is.

Two corrections to the naive "add two spaces to the flat lines after a
`repeat`" approach:

  - A line that closes a block (`end`, `until`) or continues one (`else`)
    belongs to the *enclosing* level, so it aligns with its `begin`/`repeat`/
    `if` rather than sitting inside the block.
  - When a flat `if ... then begin` sits above an already-indented body,
    moving only the header would leave that body flush with it. Deriving the
    indent from block depth moves both.

A third case is handled for the same reason: the statement after an unbraced
`if <cond> then` is that `if`'s body but opens no block, so block depth alone
would leave it flush against its own `if`. It gets one extra level, which
preserves the conventional +2 continuation the emitter already uses.

Column limit: Turbo Pascal rejects source lines longer than 127 bytes with
"Error 11: Line too long", so any line that cannot be indented within the
limit is left alone and reported.
"""

import re

from ._accel import _enabled, _rust


INDENT = 2
# TP7's hard limit; a longer line is a compile error.
DEFAULT_MAX_COL = 127

# Constructs that open a block. Only what the emitter produces:
# `begin`/`asm`/`repeat`/`case` (closed by `end`/`end`/`until`/`end`).
# Broader sets misread prose inside comments (the `var`-section
# layout note contains `with`, which once shifted every later
# line by +2); comments and literals are blanked before the scan.
OPENERS = re.compile(r"\b(begin|asm|repeat|case)\b")
# `until` closes a `repeat`; `end` closes everything else.
CLOSERS = re.compile(r"\b(until|end)\b")
# A line starting with one of these closes a block or continues one, so it
# belongs to the enclosing level rather than the inner one. `end else`,
# `end if` and friends all start with `end` and are covered by it.
CLOSER_FIRST = re.compile(r"^(end\b|until\b|else\b)")
# `if <cond> then` with no `begin` puts its single statement on the next line,
# one level in. That statement opens no block, so block depth alone would place
# it flush against its own `if`; this flags the line that owes the extra level.
UNBRACED_THEN = re.compile(r"\b(then|else)\s*$")
ENDS_BEGIN = re.compile(r"\bbegin\s*$")
# A statement that opens a block in its own right. When such a statement is
# the body of an unbraced `if <cond> then`, the `begin` belongs to the `if`'s
# own level, not one deeper - Turbo Pascal style puts them side by side:
#
#     if cond then
#     begin
#       ...
#     end;
#
# Bumping the `begin` instead would leave its contents flush with it.
# Same narrowed set as OPENERS: only blocks the emitter produces.
STARTS_BLOCK = re.compile(
    r"^(begin|asm|repeat|case)\b"
)


def blank_code(line: str) -> str:
    """Return `line` with single-line comments and string literals blanked.

    Self-contained lines only (`{...}` closed on the line, no `(* *)`);
    `plan` uses `_blank_lines`, which additionally tracks multi-line
    `{...}` and `(*...*)` across lines. Blanking rather than deleting preserves column positions, and stops
    braces or quotes inside string literals from confusing the nesting scan.
    A doubled quote ('') is an escaped quote, not a terminator.
    """
    out = []
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch == "{":
            end = line.find("}", i)
            if end == -1:
                end = n - 1
            out.append(" " * (end - i + 1))
            i = end + 1
        elif ch == "'":
            j = i + 1
            while j < n:
                if line[j] == "'":
                    if j + 1 < n and line[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            out.append(" " * (j - i + 1))
            i = j + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def desired_indents(code_lines):
    """Two spaces per enclosing block, for every line.

    Returns the indent each line should have. Block nesting sets the baseline;
    a few constructs need one extra level that nesting alone cannot express:

      - a line starting with `end`/`until`/`else` belongs to the level
        outside the block it closes;
      - the statement after an unbraced `if <cond> then` (or `else`) is that
        `if`'s body. A plain statement opens no block, so depth would leave it
        flush against its own `if`, flattening the conventional +2
        continuation. If that body instead opens a block (`begin`, `case`,
        `try`, ...), the opener stays level with the `if` and its contents get
        the level from the opener, so no extra level is added here.

    Declaration sections (`var`, `const`, `type`, `label`) do not open a block,
    so their entries get depth 0 and are never moved by this tool.
    """
    result = []
    depth = 0
    owes_level = False  # previous line ended in an unbraced `then`/`else`
    for line in code_lines:
        stripped = line.strip()
        if not stripped:
            result.append(None)  # blank line: leave as is, pending survives
            continue

        # This line is the body of the previous line's unbraced `if`/`else`.
        # If it opens a block itself, the opener belongs to the `if`'s level.
        body_opens_block = owes_level and STARTS_BLOCK.match(stripped) is not None

        if CLOSER_FIRST.match(stripped):
            level = depth - 1
        elif owes_level and not body_opens_block:
            level = depth + 1
        else:
            level = depth
        result.append(max(level, 0) * INDENT)

        opened = len(OPENERS.findall(line))
        closed = len(CLOSERS.findall(line))
        depth += opened - closed
        if depth < 0:
            depth = 0

        rstripped = line.rstrip()
        owes_level = bool(UNBRACED_THEN.search(rstripped)) and not ENDS_BEGIN.search(
            rstripped
        )

    return result


def _blank_lines(lines):
    """Blank comments and string literals, tracking state across lines.

    `blank_code` handles one self-contained line; comments in emitted
    output span lines (the multi-line `var`-section layout note), and
    `(* *)` comments need blanking too, so `plan` scans with two flags:
    inside `{...}` and inside `(*...*)`. A `{` or `'` inside a string
    stays a string; a `'` inside a comment stays a comment; `//`
    is not a comment (TPC 7.0 has no line comments).
    """
    blanked = []
    in_brace = False
    in_star = False
    for line in lines:
        out = []
        i, n = 0, len(line)
        while i < n:
            if in_brace:
                end = line.find("}", i)
                if end == -1:
                    out.append(" " * (n - i))
                    i = n
                else:
                    out.append(" " * (end - i + 1))
                    i = end + 1
                    in_brace = False
            elif in_star:
                end = line.find("*)", i)
                if end == -1:
                    out.append(" " * (n - i))
                    i = n
                else:
                    out.append(" " * (end - i + 2))
                    i = end + 2
                    in_star = False
            elif line[i] == "'":
                j = i + 1
                while j < n:
                    if line[j] == "'":
                        if j + 1 < n and line[j + 1] == "'":
                            j += 2
                            continue
                        break
                    j += 1
                out.append(" " * (j - i + 1))
                i = j + 1
            elif line[i] == "{":
                end = line.find("}", i)
                if end == -1:
                    out.append(" " * (n - i))
                    i = n
                    in_brace = True
                else:
                    out.append(" " * (end - i + 1))
                    i = end + 1
            elif line[i] == "(" and i + 1 < n and line[i + 1] == "*":
                end = line.find("*)", i)
                if end == -1:
                    out.append(" " * (n - i))
                    i = n
                    in_star = True
                else:
                    out.append(" " * (end - i + 2))
                    i = end + 2
            else:
                out.append(line[i])
                i += 1
        blanked.append("".join(out))
    return blanked


def plan(text: str, max_col: int):
    """Return (new_text, indented, skipped) without writing anything.

    `indented` and `skipped` hold 1-based line numbers.
    Routes to Rust unless disabled; the original below is the
    `TPDECOMP_RUST=0` fallback and the perf reference.
    """
    if _enabled():
        return _rust.reindent_plan(text, max_col)
    return _plan_py(text, max_col)


def _plan_py(text: str, max_col: int):
    lines = text.split("\n")
    code = _blank_lines(lines)
    want = desired_indents(code)

    indented, skipped = [], []
    for i, line in enumerate(lines):
        target = want[i]
        if target is None:
            continue
        current = len(line) - len(line.lstrip())
        if current >= target:
            continue  # already correct, or hand-placed deeper: never touch
        if len(line) + (target - current) > max_col:
            skipped.append((i + 1, len(line) + (target - current)))
            continue
        lines[i] = " " * target + line.lstrip()
        indented.append(i + 1)

    return "\n".join(lines), indented, skipped
