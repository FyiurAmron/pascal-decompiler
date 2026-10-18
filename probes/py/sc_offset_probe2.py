"""Fresh-link probe, round 2: pull bigger System spans (Crt, Dos, heap,
untyped-file and block-move helpers) and read back the StackCheck offset.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/sc_offset_probe2.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.detect import stackcheck_offset


def prog(name, uses, decls, body):
    return (f"program {name};\n{uses}\n{decls}\nprocedure F; far;\nbegin\n{body}\nend;\n"
            f"begin\n  F;\nend.\n")


SOURCES = {
    "SCCRT": prog("SCCRT", "uses Crt;", "var C: Char;",
                  "  ClrScr;\n  GotoXY(3, 4);\n  Write('k');\n  C := ReadKey;\n  Sound(100);\n  NoSound;"),
    "SCDOS": prog("SCDOS", "uses Dos;", "var H, M, S, F: Word; Y: LongInt;",
                  "  GetTime(H, M, S, F);\n  Y := DiskFree(0);\n  WriteLn(H, Y);"),
    "SCMEM": prog("SCMEM", "", "type P = ^Integer;\nvar Q: P; I: Integer;",
                  "  GetMem(Q, 100);\n  Q^ := 7;\n  I := Q^;\n  FreeMem(Q, 100);\n  WriteLn(I);"),
    "SCMOVE": prog("SCMOVE", "", "var A: array[0..199] of Byte; B: array[0..199] of Byte;",
                   "  FillChar(A, SizeOf(A), 0);\n  Move(A, B, SizeOf(A));\n  WriteLn(B[0]);"),
    "SCFILE2": prog("SCFILE2", "", "var F: file; G: file of Integer; L: LongInt;",
                    "  Assign(F, 'a');\n  Rewrite(F, 1);\n  L := FileSize(F);\n"
                    "  Seek(F, 0);\n  Close(F);\n  Erase(F);\n  WriteLn(L);"),
    "SCALL": prog("SCALL", "uses Crt, Dos;", "var C: Char; H, M, S, F: Word; A: array[0..99] of Byte;",
                  "  ClrScr;\n  GetTime(H, M, S, F);\n  FillChar(A, SizeOf(A), H);\n"
                  "  WriteLn(H, M);\n  C := ReadKey;\n  Write(C);"),
}

out = dosbox.compile_all("7.01", SOURCES, timeout=600)
for name in SOURCES:
    exe = out.get(name + ".EXE")
    if exe is None:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(f"{name}: REJECTED", [ln.strip() for ln in log.splitlines() if "rror" in ln][:3])
        continue
    Path(f"build/tmp/{name}.EXE").write_bytes(exe)
    off = stackcheck_offset(exe)
    print(f"{name}: {len(exe)} bytes, StackCheck -> {hex(off) if off is not None else None}")
print("SC-OFFSET-PROBE2-OK")
