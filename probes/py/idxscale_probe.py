"""Stride-4/stride-15 index codegen for the OTCHLAN T58/T46 tables.

T581: 1-based array[1..8] of record{A, B: Word} with a Byte
counter (game PREFIX_17 L1566): reads, compares, stores on
both fields - pins the shl-scaled folded-base form.
T582: the T581 battery with a frame-local Byte counter -
pins the local spelling of the read, the compare, and
the zero and const stores.
T583: stride-4 record{A: Word; B, C: Byte} with a Byte
counter - pins the byte-field read, compare, and zero
and const stores (shl scale).
T584: stride-34 record{B0, B1: Byte; W: array[0..15]
of Word} with a Byte counter - pins the same over a
mul scale (game 31C9 family).
T461: 1-based array[1..210] of the 15-byte record with a Word
counter: word-field read/store/compare/mul-read - pins the
folded `[di + D]` word form (EQB in tableidx_probe pins the
string-field explicit-add form only).
T462: the nested game-2667 chain `B := Trunc(T46[T58[K].A] /
20.0) + 1` with a Byte dest - pins the mul-order variant
(`mov dx,0Fh; mul dx` when the index rides ax), the Real
const triple, trunc, +1 and byte store.
T463: `Str(T46val, LStr)` nested value plus const candidates
16.0/20.0/32.0 to name the game's 85 00 00 00 20 00 triple.
T464: text-file Write/Read/ReadLn over the 15-byte record's
Integer and string[8] fields with a global Word counter -
pins the LongInt-widened Write value, the temp-mediated
Read store, the string field's explicit-add dest arm, and
the trailing io_check (game OTCHLAN 09EC/0990/0929 sites).
T465: flat-counter value forms over Integer fields: const-first
and field-first multiplies, Trunc(field / const) stored,
added, and passed as a call argument (game OTCHLAN 2633/
2661/2682/4305 shapes), plus Trunc(20 * field / const)
for the mul-fed conversion (game OTCHLAN 4273), plus
call-fed Trunc, pushed-call-plus-Trunc, stashed-call
combine, and pushed-Trunc-minus-call (game OTCHLAN 2666/
3205/3223 shapes).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/idxscale_probe.py
"""
import sys
sys.path.insert(0, "tests")
import emu
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CANDS = {
    "T581": ("program T581;\ntype R = record A, B: Word; end;\n"
             "var T: array[1..8] of R;\nvar K: Byte;\nvar W: Word;\n"
             "procedure F; far;\nbegin\n"
             "  W := T[K].A;\n  W := T[K].B;\n"
             "  if T[K].A = 5 then T[K].A := 6;\n"
             "  if T[K].B <> 0 then T[K].B := 0;\n"
             "  T[K].A := W + 1000;\n"
             "end;\nbegin\n  K := 3;\n  F;\nend.\n"),
    "T582": ("program T582;\ntype R = record A, B: Word; end;\n"
             "var T: array[1..8] of R;\n"
             "procedure F; far;\nvar K: Byte;\nvar W: Word;\nbegin\n"
             "  K := 3;\n"
             "  W := T[K].A;\n"
             "  if T[K].A = 5 then T[K].A := 6;\n"
             "  if T[K].B <> 0 then T[K].B := 0;\n"
             "end;\nbegin\n  F;\nend.\n"),
    "T583": ("program T583;\ntype R = record A: Word; B, C: Byte; end;\n"
             "var T: array[1..8] of R;\nvar K: Byte;\nvar W: Word;\nvar V: Byte;\n"
             "procedure F; far;\nbegin\n"
             "  W := T[K].B;\n"
             "  V := T[K].C;\n"
             "  if T[K].B = 5 then T[K].B := 6;\n"
             "  if T[K].C <> 0 then T[K].C := 0;\n"
             "end;\nbegin\n  K := 3;\n  F;\nend.\n"),
    "T584": ("program T584;\ntype R = record B0, B1: Byte; W: array[0..15] of Word; end;\n"
             "var T: array[1..8] of R;\nvar K: Byte;\nvar V: Byte;\n"
             "procedure F; far;\nbegin\n"
             "  V := T[K].B0;\n"
             "  if T[K].B0 = 5 then T[K].B0 := 6;\n"
             "  if T[K].B1 <> 0 then T[K].B1 := 0;\n"
             "end;\nbegin\n  K := 3;\n  F;\nend.\n"),
    "T461": ("program T461;\ntype R = record A, B, C: Word; S: string[8]; end;\n"
             "var T: array[1..210] of R;\nvar I: Word;\nvar W: Word;\n"
             "procedure F; far;\nbegin\n"
             "  W := T[I].A;\n  W := T[I].B;\n  W := T[I].C;\n"
             "  T[I].A := W * 20;\n"
             "  if T[I].B = 5 then T[I].B := 6;\n"
             "end;\nbegin\n  I := 3;\n  F;\nend.\n"),
    "T462": ("program T462;\ntype R4 = record A, B: Word; end;\n"
             "type R15 = record A, B, C: Word; S: string[8]; end;\n"
             "var T4: array[1..8] of R4;\nvar T15: array[1..210] of R15;\n"
             "var K: Byte;\nvar B: Byte;\n"
             "procedure F; far;\nbegin\n"
             "  B := Byte(Trunc(T15[T4[K].A].B / 20.0) + 1);\n"
             "end;\nbegin\n  K := 3;\n  F;\nend.\n"),
    "T463": ("program T463;\ntype R15 = record A, B, C: Word; S: string[8]; end;\n"
             "var T15: array[1..210] of R15;\nvar I: Word;\nvar R: Real;\n"
             "procedure F; far;\nvar L: string;\nbegin\n"
             "  Str(T15[I].C, L);\n"
             "  R := 16.0;\n  R := 20.0;\n  R := 32.0;\n"
             "end;\nbegin\n  I := 3;\n  F;\nend.\n"),
    "T464": ("program T464;\ntype R15 = record A, B, C: Integer; S: string[8]; end;\n"
             "var T15: array[1..210] of R15;\nvar I: Word;\nvar F: Text;\n"
             "procedure P; far;\nbegin\n"
             "  WriteLn(F, T15[I].A);\n"
             "  WriteLn(F, T15[I].B);\n"
             "  ReadLn(F, T15[I].A);\n"
             "  ReadLn(F, T15[I].S);\n"
             "end;\nbegin\n  Assign(F, 'x');\n  Rewrite(F);\n  I := 3;\n  P;\nend.\n"),
    "T465": ("program T465;\ntype R15 = record A, B, C: Integer; S: string[8]; end;\n"
             "var T15: array[1..210] of R15;\nvar I: Word;\nvar W: Word;\nvar J: Integer;\nvar L: LongInt;\n"
             "procedure Q(X: Word); far;\nbegin\n  W := X;\nend;\n"
             "function QF(X: Word): Word; far;\nbegin\n  QF := X;\nend;\n"
             "procedure P; far;\nbegin\n"
             "  W := 20 * T15[I].B;\n"
             "  W := T15[I].A * 10;\n"
             "  L := Trunc(T15[I].B / 32.0);\n"
             "  L := Trunc(T15[I].A / 20.0) + 1;\n"
             "  Q(Trunc(T15[I].C / 20.0));\n"
             "  L := Trunc(20 * T15[I].B / 32.0);\n"
             "  L := Trunc(QF(I) * 30.0);\n"
             "  L := QF(Trunc(T15[I].C / 20.0)) + Trunc(T15[I].B / 32.0);\n"
             "  L := J + QF(Trunc(T15[I].C / 20.0));\n"
             "  L := Trunc(QF(I) * 30.0) - QF(I);\n"
             "end;\nbegin\n  I := 3;\n  P;\nend.\n"),
}

if __name__ == "__main__":
    out = emu.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        for ins in disassemble(bytes(mz.image[lo:hi]), 0, set()):
            print("  %04X %-16s %s" % (ins.addr, ins.raw.hex(" "), ins.text))
