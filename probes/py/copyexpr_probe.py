"""Copy-expression hypothesis: function-form Copy feeding Length/index.

Game TPD17C6.P0004 calls str_copy_fn (0AA8h) with an explicit
temp arm, then `pop di; pop es` (the core's `retf 8` leaves
the hidden result pointer), reads Length through es:[di],
indexes L770 by it (`mov di, ax`, non-canonical), and
`cmp [bp+di-302h], 3Bh` + jne/jmp spells the `= ';'`
Break-out. If the probe's shapes match (Copy value into
Length; var-index char compare with Break; the full combo),
0AA8 gets consumer rows; otherwise the hypothesis dies.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.reconstruct import analyse
CANDS = {
    "C1": "program C1;\nvar A: string;\nvar N: Byte;\nvar X: Byte;\n"
          "procedure F; far;\nbegin\n"
          "  X := Length(Copy(A, 1, N));\nend;\n"
          "begin\n  A := 'abcdef';\n  N := 3;\n  F;\nend.\n",
    "C2": "program C2;\nvar S: string;\nvar I: Byte;\n"
          "procedure P; far;\nvar J: Byte;\nbegin\n"
          "  for J := 1 to Length(S) do begin\n"
          "    if S[I] = ';' then Break;\n  end;\nend;\n"
          "begin\n  S := 'a;b';\n  I := 2;\n  P;\nend.\n",
    "C3": "program C3;\nvar A: string;\nvar S: string;\nvar N: Byte;\n"
          "procedure P; far;\nvar J: Byte;\nbegin\n"
          "  for J := 1 to Length(A) do begin\n"
          "    S := Copy(A, 1, J);\n"
          "    if S[Length(Copy(A, 1, N))] = ';' then Break;\n"
          "  end;\nend;\n"
          "begin\n  A := 'a;b';\n  N := 2;\n  P;\nend.\n",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            print("COMPILE-FAIL")
            continue
        blob = out[name + ".EXE"]
        mz = parse_mz(blob)
        _, _, system_seg, _, _ = analyse(blob)
        bounds = dict(mz.relocation_segment_ranges())
        helpers = shape_offsets(
            mz.image[system_seg * 16:bounds[system_seg] * 16])
        for off, shape in sorted(helpers.items()):
            if shape.name in ("str_copy_fn", "str_copy", "str_append"):
                print("  helper %04X -> %s pops=%s" % (
                    off, shape.name, shape.pops))
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        for ins in disassemble(seg, 0, set()):
            print("  %04X %-16s %s" % (
                ins.addr, ins.raw.hex(" "), ins.text))
