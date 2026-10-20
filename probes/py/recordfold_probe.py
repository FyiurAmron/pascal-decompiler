"""Folded 1-based record-table field codegen.

Vision (source first, bytes later): the table code in 13ED
and 17C6 is ordinary Pascal over a 1-based array of packed
records. The source declares the array at its true base; the
compiler folds one stride into every scaled field address,
so the generated code adds `I*stride + true_base - stride`
for field 0 and the matching displacements for later fields.
The array element type is a packed record (fields at their
declared offsets, a string field sized by its capacity), not
a byte blob. Allowed deviation: literal spellings and the
surrounding routine differ; only the field-address lowering
and the statement shapes are claimed.

Game 13ED keeps a 40-element record table whose first source
element is at ds:31EAh. The compiler folds one stride out of
the index expression, so the code adds 31C8h, 31C9h, 31CAh,
and 31E9h to `I*22h` while the declared array base is one
stride later. R1/R2 pin that lowering for a 1-based record
array with byte, string[30], and byte fields, plus the Write
sequence for its string and byte fields.

Game 17C6:0721 uses the same shape at a different size:
stride 15, Word fields at +0/+2/+4, string[8] at +6. R3 is
the narrow hypothesis for that region: a 210-element 1-based
array whose loop writes B, S, A, C in game order, followed by
`A := 20 * B`. It predicts the folded `I*15 + base - 15`
addresses, the immediate-first MUL read of field B, and the
string-insert destination at +6. R4 isolates the caller
shapes for a scaled record Word field and a far record
argument, the two push forms parameter-hole sizing accepts.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CANDS = {
    "R1": (
        "program R1;\n"
        "type TRec = record A, B: Byte; S: string[30]; F: Byte; end;\n"
        "var T: array[1..40] of TRec;\n"
        "    I: Byte;\n"
        "procedure F; far;\n"
        "begin\n"
        "  I := 1;\n"
        "  T[I].A := 0;\n"
        "  T[I].B := 1;\n"
        "  T[I].S := 'abc';\n"
        "  T[I].F := 0;\n"
        "end;\n"
        "begin\n"
        "  F;\n"
        "end.\n"),
    "R2": (
        "program R2;\n"
        "type TRec = record A, B: Byte; S: string[30]; F: Byte; end;\n"
        "var T: array[1..40] of TRec;\n"
        "    I: Byte;\n"
        "procedure F; far;\n"
        "begin\n"
        "  WriteLn(T[I].S, T[I].B);\n"
        "end;\n"
        "begin\n"
        "  F;\n"
        "end.\n"),
    "R4": (
        "program R4;\n"
        "type TRec = record A, B, C: Word; S: string[8]; end;\n"
        "var T: array[1..20] of TRec;\n"
        "procedure Q(A: Word; var R: TRec); far;\n"
        "begin\n"
        "  R.A := A;\n"
        "end;\n"
        "procedure P; far;\n"
        "var I: Byte;\n"
        "begin\n"
        "  I := 3;\n"
        "  Q(T[I].A, T[I]);\n"
        "end;\n"
        "begin\n"
        "  P;\n"
        "end.\n"),
    "R3": (
        "program R3;\n"
        "type TRec = record A, B, C: Word; S: string[8]; end;\n"
        "var T: array[1..210] of TRec;\n"
        "    I: Byte;\n"
        "    Z: array[0..1200] of Byte;\n"
        "procedure F; far;\n"
        "begin\n"
        "  I := 1;\n"
        "  while I <= 200 do begin\n"
        "    T[I].B := 2;\n"
        "    T[I].S := 'ks332;';\n"
        "    T[I].A := 40;\n"
        "    Z[I + 1000] := 0;\n"
        "    T[I].C := 0;\n"
        "    I := I + 1;\n"
        "  end;\n"
        "  I := 1;\n"
        "  while I <= 200 do begin\n"
        "    T[I].A := 20 * T[I].B;\n"
        "    Z[I + 1000] := 1;\n"
        "    I := I + 1;\n"
        "  end;\n"
        "end;\n"
        "begin\n"
        "  F;\n"
        "end.\n"),
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        for ins in disassemble(seg, 0, set()):
            print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "),
                                        ins.text))
