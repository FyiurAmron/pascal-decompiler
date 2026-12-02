"""Build a standalone S4 oracle from live Python splitter epochs."""

import json


def _line_row(line):
    def escaped(text):
        return (text.replace("%", "%25").replace("\t", "%09")
                .replace("\n", "%0A").replace("\r", "%0D"))

    def optional(value):
        return "-" if value is None else str(value)

    def numbers(values):
        return ",".join(map(str, values)) or "-"

    flags = (line.is_comment + 2 * line.stmt + 4 * line.plabel + 8 * line.cont)
    span = "-" if line.span is None else numbers(line.span)
    fields = [
        flags, line.nbytes, numbers(line.defs), numbers(line.refs),
        span, optional(line.call_to), optional(line.site), line.extra_cost,
        escaped(line.text), "-" if line.frame is None else escaped(repr(line.frame)),
        escaped(repr(line.and_parts)) if line.and_parts else "-",
    ]
    ins = line.insn
    if ins is not None:
        fields.extend((
            ins.addr, ins.raw.hex(), ins.id, int(ins.reloc), optional(ins.branch_target),
            "-" if ins.far_call is None else numbers(ins.far_call),
            escaped(ins.mnemonic), escaped(ins.op_str),
        ))
    def insn_rows(insns):
        if insns is None:
            return None
        return [(row.addr, row.raw.hex(), row.id, row.reloc, row.branch_target,
                 row.far_call, row.mnemonic, row.op_str) for row in insns]

    fields.extend(("meta", json.dumps((insn_rows(line.shape_insns),
                                       insn_rows(line.twin_insns),
                                       line.jump_target), separators=(",", ":"))))
    return "\t".join(map(str, (*fields, ".")))


def split_reference(epochs, reconstruct):
    dictionary = {}

    def indices(lines):
        return [dictionary.setdefault(row, len(dictionary))
                for row in map(_line_row, lines)]

    def condition(text):
        return (text, repr(reconstruct._cond_extra(text)))

    def db_counts(raw):
        return [line.nbytes for line in
                reconstruct._db_lines([reconstruct._data_byte(byte) for byte in raw])]

    raw_cases = {raw: db_counts(raw) for raw in (b"", b"\x00", bytes(range(256)), bytes(400))}
    targets = {0, 1, 0xFFFF, 0x10000}
    cases = []
    for epoch in epochs:
        items = epoch["items"]
        definitions = {target: index for index, line in enumerate(items)
                       for target in line.defs}
        conditions = {}
        for line in items:
            targets.update(line.defs)
            targets.update(line.refs)
            if line.insn is not None and line.insn.raw not in raw_cases:
                raw_cases[line.insn.raw] = db_counts(line.insn.raw)
            text = line.text.strip()
            if line.stmt and text.startswith("if "):
                conditions[text] = repr(reconstruct._cond_extra(text))
        consts = epoch["consts"]
        cap = consts["stmt_target"] if epoch["cap"] is None else epoch["cap"]
        error = epoch["exc"]
        cases.append({
            "items": indices(items),
            "mutated": indices(epoch["mutated"]),
            # Keep full precision across JSON and use Rust's exact float parser.
            "costs": [repr(reconstruct._line_cost(line, definitions, index))
                      for index, line in enumerate(items)],
            "conditions": list(conditions.items()),
            "metric": [repr(consts[name]) for name in
                       ("def_extra", "stmt_extra", "if_extra", "numif_extra")],
            "block_extra": repr(epoch["block_extra"]),
            "cap": repr(cap),
            "ranges": epoch["ranges"] if error is None else None,
            "far_pins": error[1] if error is not None and error[0] == "far" else None,
        })
    return {
        "dictionary": list(dictionary),
        "epochs": cases,
        "bytes": [reconstruct._data_byte(byte) for byte in range(256)],
        "db": {raw.hex(): counts for raw, counts in raw_cases.items()},
        "edges": [condition(text) for text in
                  ("if A = 'x' then", "if A <> 'x' then", "if A > 3 then", "if B then")],
        "labels": [(target, reconstruct._pascal_label_name(target)) for target in sorted(targets)],
    }
