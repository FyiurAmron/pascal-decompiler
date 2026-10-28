"""`+` vs `Concat` chain temp order (game 0D57:P63F9 rule).

Context: 0D57:P63F9 chains a plain-copy definer (temp 0x218),
a char into 0x318, a bare append and a tail - the definer is
SHALLOWER than the operand. Hypothesis: the operator spelling
selects the temp order. Battery: the same self-append through
`+` (V1) and through explicit `Concat` (C1). Falsification of
the null: `+` always places the definer DEEPER than the
operand (accumulator fresh-below: V1 0x30A over 0x20A), while
`Concat` places the definer SHALLOWER (accumulator reusing the
top dead level: C1 0x20A under 0x30A) - the game order. The
row renders threaded chains with the spelling matching the
observed temp geometry. Compiled with 7.0.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import main_segment, parse_mz

CASES = {
    # V1: `D := D + S[K]` (plus form)
    "V1": ("program V1;\n"
           "procedure P(S: string; K: Word); far;\n"
           "var D: string[8];\n"
           "begin\n"
           "  D := S[1];\n"
           "  D := D + S[K];\n"
           "end;\n"
           "begin\n"
           "  P('abcdef', 3);\n"
           "end.\n"),
    # C1: `D := Concat(D, S[K])` (concat form, game order)
    "C1": ("program C1;\n"
           "procedure P(S: string; K: Word); far;\n"
           "var D: string[8];\n"
           "begin\n"
           "  D := S[1];\n"
           "  D := Concat(D, S[K]);\n"
           "end;\n"
           "begin\n"
           "  P('abcdef', 3);\n"
           "end.\n"),
}


def chain_order(name, exe):
    """(definer temp, operand temp) of the self-append chain."""
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    ins = disassemble(bytes(mz.image[lo:hi]), 0, set())
    seg = max({i.far_call[0] for i in ins if i.far_call is not None})
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(bytes(mz.image[seg * 16:bounds[seg] * 16]))
    copy = next(off for off, h in helpers.items()
                if h.name == "str_copy")
    for n, insn in enumerate(ins):
        if insn.mnemonic != "lcall" or insn.far_call is None \
                or insn.far_call[1] != copy:
            continue
        rest = [helpers.get(i.far_call[1]).name
                for i in ins[n + 1:n + 20]
                if i.mnemonic == "lcall" and i.far_call is not None
                and helpers.get(i.far_call[1]) is not None]
        if rest[:2] != ["str_of_char", "str_append"]:
            continue
        # The definer temp opens the chain: walking back
        # from the copy call, the first temp arm is the
        # source, the second is the definer temp. The operand
        # temp is the first temp arm after the call.
        def is_temp(i):
            return i.mnemonic == "lea" and len(i.raw) == 4 \
                and not i.reloc and int.from_bytes(
                    i.raw[2:], "little", signed=True) < -0x100
        def is_arm(m):
            return is_temp(ins[m]) and m + 2 <= len(ins) \
                and ins[m + 1].raw == b"\x16" \
                and ins[m + 2].raw == b"\x57"
        arms = [m for m in range(n - 1, max(-1, n - 12), -1)
                if is_arm(m)]
        assert len(arms) >= 2, (name, n)
        defi = -int.from_bytes(ins[arms[1]].raw[2:], "little",
                               signed=True)
        oper = next(-int.from_bytes(i.raw[2:], "little",
                                    signed=True)
                    for i in ins[n + 1:n + 12] if is_temp(i))
        return defi, oper
    raise AssertionError((name, "no chained definer"))


def main():
    out = dosbox.compile_all("7.0", CASES, timeout=600)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1", "replace")
            print("COMPILE-FAIL", name,
                  [line.strip() for line in log.splitlines()
                   if "Error" in line][:2])
            raise SystemExit(1)
    defi_v1, op_v1 = chain_order("V1", out["V1.EXE"])
    defi_c1, op_c1 = chain_order("C1", out["C1.EXE"])
    print("V1 (`+`): definer", hex(defi_v1), "operand", hex(op_v1))
    print("C1 (`Concat`): definer", hex(defi_c1),
          "operand", hex(op_c1))
    # `+` puts the definer deeper; `Concat` puts it shallower.
    assert defi_v1 > op_v1, (hex(defi_v1), hex(op_v1))
    assert defi_c1 < op_c1, (hex(defi_c1), hex(op_c1))
    print("CONCATCHAIN-OK (`+` deepens the definer, `Concat` shallows it)")


if __name__ == "__main__":
    main()
