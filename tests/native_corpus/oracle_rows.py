"""Instruction rows exchanged with standalone test fixtures."""


def instruction_row(ins):
    target = "-" if ins.branch_target is None else str(ins.branch_target)
    far_call = "-" if ins.far_call is None else "%d:%d" % ins.far_call
    return "\t".join((str(ins.addr), ins.raw.hex(), ins.mnemonic, ins.op_str,
                      str(ins.reloc).lower(), target, far_call, str(ins.id)))


def fixture_value(value):
    """Encode the values accepted by tests/support/fixture_value.rs."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return f"s{len(value.encode('utf-8'))}:{value}"
    if isinstance(value, dict):
        value = sorted(value.items())
    if isinstance(value, (set, frozenset)):
        value = sorted(value)
    if isinstance(value, (tuple, list)):
        return "[" + ",".join(map(fixture_value, value)) + "]"
    raise TypeError(type(value))
