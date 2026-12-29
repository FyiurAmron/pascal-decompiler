"""Decide whether standalone Pascal output is worse than the Python output.

Compare one routine at a time. The Python statements must occur in order
among the Rust statements, and the Rust instructions in order among the
Python instructions. Typed refinements, symbolic operands and symbolic
branches satisfy the comparison in one direction only. Anything without a
rule is reported as worse. Byte identity is a separate check: this module
never proves that either source is correct.
"""

import re

COMMENT = re.compile(r"'(?:[^'\n]|'')*'|\{[^}]*\}|\(\*.*?\*\)", re.S)
HEADER = re.compile(r"^(procedure|function|constructor|destructor)\s+([\w.]+)", re.I)
SIMPLE = r"(?!(?:begin|if|for|while|with|case|repeat|end|asm)\b)(?:'[^']*'|[^;'])+?"
UNBRACED = re.compile(rf"(?<!\bFalse )\b(then|else)\s+({SIMPLE})\s*(;|\belse\b)")
FIELD = re.compile(r"^(\w+): (.+);$")
JUMP = r"(?:j[a-z]+|loop[a-z]*)"
RAW_JUMP = re.compile(rf"db .*\{{ ({JUMP}) (?:short )?0x([0-9a-f]+)\b", re.I)
SHORT = dict(zip(range(0x70, 0x80), (
    "jo jno jb jae je jne jbe ja js jns jp jnp jl jge jle jg").split()))
SHORT.update({0xEB: "jmp", 0xE9: "jmp", 0xE3: "jcxz", 0xE2: "loop"})
SIZES = {"byte": 1, "shortint": 1, "char": 1, "boolean": 1, "integer": 2,
         "word": 2, "longint": 4, "pointer": 4, "real": 6, "double": 8,
         "single": 4, "comp": 8, "extended": 10, "string": 256, "text": 256}


def strip(text):
    return COMMENT.sub(lambda m: m[0] if m[0][0] == "'" else " ", text)


def size(kind):
    kind = kind.lower()
    if kind.startswith("^"):
        return 4
    array = re.fullmatch(r"array\[(\d+)\.\.(\d+)\] of (.+)", kind)
    if array:
        element = size(array[3])
        return element and element * (int(array[2]) - int(array[1]) + 1)
    bounded = re.fullmatch(r"string\[(\d+)\]", kind)
    return int(bounded[1]) + 1 if bounded else SIZES.get(kind)


class Routine:
    def __init__(self, name, header=""):
        self.name, self.header = name, header
        self.fields, self.pascal, self.asm = [], [], []
        self.uses, self.directives = [], []


def instruction(line):
    """Return an instruction with branches as (mnemonic, target, symbolic)."""
    raw = RAW_JUMP.match(line)
    if raw:
        return raw[1].lower(), int(raw[2], 16), False
    code = strip(line).strip()
    data = re.fullmatch(r"db ([$0-9A-Fh, ]+)", code)
    if data:
        values = [int(item.strip().strip("$h"), 16) for item in data[1].split(",")]
        if values[0] in SHORT and len(values) == (3 if values[0] == 0xE9 else 2):
            return SHORT[values[0]], None, False
    jump = re.fullmatch(rf"({JUMP}) (?:near ptr |short )?@?L([0-9A-F]{{4}})", code)
    if jump:
        return jump[1], int(jump[2], 16), True
    # A call to a procedure of the same source is near either way.
    return re.sub(r"^call near ptr (?=[A-Za-z_]\w*$)", "call ", code)


def parse(text):
    """Split source into routines, keeping Pascal and assembly apart."""
    text = re.sub(r"(?ms)^\s*(label|uses)\b[^;]*;", lambda m: " ".join(m[0].split()), text)
    # Comments spanning lines are documentation. Inline ones name branches.
    text = re.sub(r"\{[^}]*\n[^}]*\}|\(\*.*?\*\)", " ", text, flags=re.S)
    # Rust declares TPDLOW's tables in a unit. An exact link checks the bytes.
    text = re.sub(r"(?m)^const\n(?:  K[0-9A-F]{4}: .*\n(?:    .*\n)*)+", "", text)
    current = Routine("")
    routines, forwards, in_asm = [current], {}, False
    for line in text.splitlines():
        line = line.strip()
        code = strip(line).strip()
        if in_asm:
            if code == "end;":
                in_asm = False
            elif code and not re.fullmatch(r"@?L[0-9A-F]{4}:", code):
                current.asm.append(instruction(line))
            continue
        if code == "asm":
            in_asm = True
            continue
        inline = re.fullmatch(r"asm (.+) end;?", code)
        if inline:
            current.asm.append(instruction(inline[1]))
            continue
        if not code or re.fullmatch(r"L[0-9A-F]{4}:", code) or code.startswith("label "):
            if line.startswith(("{$", "(*$")):
                current.directives.append(line)
            continue
        header = HEADER.match(code)
        if header and code.endswith(" forward;"):
            forwards[header[2].lower()] = code.removesuffix(" forward;")
            continue
        field = FIELD.match(code)
        if header:
            # The body of a forward declaration omits the parameters.
            name = header[2].lower()
            current = Routine(name, forwards.get(name, code))
            routines.append(current)
        elif code.startswith("uses "):
            current.uses.append([name.strip() for name in code[5:-1].split(",")])
        elif field and ":=" not in code:
            current.fields.append((field[1], field[2]))
        else:
            current.pascal.append(code)
    return routines


def statements(lines):
    """Undo line wrapping without looking inside string literals.

    A branch with one simple statement gets the optional `begin` and `end`.
    """
    def braced(match):
        # `then X else Y` needs the second branch as well.
        end = "end;" if match[3] == ";" else "end else"
        return f"{match[1]} begin {match[2]}; {end}"

    text = UNBRACED.sub(braced, " ".join(lines))
    text = re.sub(rf"\bend else\s+({SIMPLE});", r"end else begin \1; end;", text)
    out = []
    for line in text.split(";"):
        line = re.sub(r"\s+", " ", line).strip()
        for part in re.split(r"(?<=\bbegin) |(?<=\brepeat) |(?<=\belse) (?=\w)|^(end) (?=\w)", line):
            if part and part.strip():
                out.append(part.strip())
    return out


def symbolic(line):
    return re.sub(r"\[(?:\w+\.)?[GBF]([0-9A-F]{4})\]", lambda m: f"[{int(m[1], 16):X}]", line)


def numeric(line):
    return re.sub(r"\[0?([0-9A-F]+)h\]", lambda m: f"[{int(m[1], 16):X}]", line)


def same_instruction(rust, python):
    if isinstance(rust, tuple) and isinstance(python, tuple):
        if rust[0] != python[0] or python[2] and not rust[2]:
            return False
        return python[1] is None or rust[1] == python[1]
    if rust == python:
        return True
    # Only the Rust side may replace a displacement by a name.
    return (isinstance(rust, str) and isinstance(python, str)
            and symbolic(rust) != rust and symbolic(rust) == numeric(python))


def same_statement(python, rust):
    # The unit name of a call or of a low table is optional.
    python = python.replace("TPDLOW.Low.K", "K")
    if re.sub(r"^TPD[0-9A-F]{4}\.(?=P[0-9A-F]{4}\b)", "", python) == rust:
        return True
    # A string compared or cleared through its length byte.
    return python == rust or "''" in rust and "''" not in python \
        and re.sub(r"''", "0", rust) == python


def missing(needed, available, match):
    """Return the needed items that do not occur in order (greedy)."""
    lost, start = [], 0
    for item in needed:
        found = next((i for i in range(start, len(available)) if match(item, available[i])), None)
        if found is None:
            lost.append(item)
        else:
            start = found + 1
    return lost


def compare_fields(python, rust, notes, joins=False):
    if python == rust:
        return []
    filler = re.compile(r"(?:Pad\d*|Frame|F[0-9A-F]{4})$")
    old = {name: kind for name, kind in python if not filler.match(name)}
    new = {name: kind for name, kind in rust if not filler.match(name)}
    worse = []
    for name, kind in old.items():
        other = new.get(name)
        if other == kind:
            continue
        refined = other and other.startswith("string") and (
            kind == "Byte" or kind.startswith("string") and size(other) < size(kind))
        if not refined:
            worse.append(f"declaration {name}: {kind} -> {other}")
    # Views allocate nothing. All other storage must keep its extent.
    extents = [[size(kind) for _, kind in side if " absolute " not in kind]
               for side in (python, rust)]
    if None in extents[0] + extents[1]:
        known = [[item for item in side if size(item[1]) is None and " absolute " not in item[1]]
                 for side in (python, rust)]
        if known[0] != known[1]:
            worse.append("unmeasured declarations differ")
        extents = [[value or 0 for value in side] for side in extents]
    # TPC allocates a 256-byte temporary for a recovered concatenation.
    freed = sum(extents[0]) - sum(extents[1])
    if freed and not (joins and freed == 256):
        worse.append(f"storage extent {sum(extents[0])} -> {sum(extents[1])}")
    if not worse:
        notes.add("better: declarations")
    return worse


def planned_names(text):
    """Undo the names that only Rust gives.

    Python numbers the program's routines in address order, and its labels
    have the prefix `L`.
    """
    text = re.sub(r"\bLbl(?=[0-9A-F]{4,}\b)", "L", text)
    if not re.search(r"(?m)^program ", strip(text)):
        return text
    declared = re.findall(r"(?m)^(?:procedure|function|constructor|destructor) (?:\w+\.)?(P[0-9A-F]{4}(?:_Main)?)\b", text)
    for index, name in enumerate(sorted(set(declared))):
        text = re.sub(rf"(?<!\bTPD[0-9A-F]{{4}}\.)\b{name}\b", f"TPD_CODE_PREFIX_{index:02X}", text)
    return text


def compare(python, rust, companions=frozenset()):
    """Return (notes, worse) for one pair of Pascal sources."""
    rust = planned_names(rust)
    if python == rust:
        return set(), []
    notes, worse = set(), []
    old, new = parse(python), parse(rust)
    if [r.name for r in old] != [r.name for r in new]:
        return notes, ["routine names or order differ"]
    for p, r in zip(old, new):
        where = p.name or "<head>"
        found = []
        if p.header != r.header:
            result = re.sub(r"^function (\w+)((?:\(.*?\))?): \w+;", r"procedure \1\2;", r.header)
            if result == p.header:
                notes.add("better: function results")
            else:
                found.append(f"header {p.header!r} -> {r.header!r}")
        if p.uses != r.uses:
            kept = [[[n for n in names if n not in companions] for names in side]
                    for side in (p.uses, r.uses)]
            kept = [[names for names in side if names] for side in kept]
            if kept[0] == kept[1]:
                notes.add("policy: System companion units")
            else:
                found.append(f"uses {p.uses} -> {r.uses}")
        ps, rs = statements(p.pascal), statements(r.pascal)
        lost = missing(ps, rs, same_statement)
        extra = missing(rs, ps, lambda a, b: same_statement(b, a))
        live = " ".join(s for s in extra if not s.startswith("if False then "))
        joins = any(" + " in s and "'" in s for s in extra)
        found += compare_fields(p.fields, r.fields, notes, joins)
        directives = [d for d in r.directives if d != "{$V-}" or d in p.directives]
        # One {$I-} region or a pair around each statement: the generated
        # code is the same, and an exact link checks it.
        io = lambda side: [d for d in side if not d.upper().startswith("{$I")]
        if directives != p.directives and io(directives) == io(p.directives):
            notes.add("policy: scope of the I/O checks")
        elif directives != p.directives:
            found.append(f"directives {p.directives} -> {r.directives}")
        elif r.directives != p.directives:
            notes.add("policy: relaxed VAR string checks")
        for item in lost:
            # A dead literal write is redundant once live code uses it.
            pool = re.fullmatch(r"if False then \w+ := ('.*')", item)
            if pool and pool[1] in live:
                notes.add("better: live literals")
            else:
                found.append(f"lost statement {item!r}")
        gained = missing(r.asm, p.asm, same_instruction)
        found += [f"added assembly {item!r}" for item in gained]
        dropped = len(p.asm) - len(r.asm)
        if dropped > 0 and not extra:
            found.append(f"{dropped} instructions dropped without a statement")
        elif dropped > 0:
            notes.add("better: Pascal for assembly")
        elif extra:
            found.append(f"unexplained statement {extra[0]!r}")
        if p.asm != r.asm and not gained and not dropped:
            notes.add("better: symbolic operands or branches")
        worse += [f"{where}: {item}" for item in found]
    if not notes and not worse:
        notes.add("layout")
    return notes, worse
