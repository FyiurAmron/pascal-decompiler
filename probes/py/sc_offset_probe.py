"""Fresh-link probe: does OUR TPC 7.01 place StackCheck at different
System offsets depending on program content?

Six programs with escalating System-helper usage, one DOSBox session.
Each has a framed far procedure under default {$S+} so StackCheck links.
The StackCheck offset is read back from each fresh EXE with the same
shape rule detect.stackcheck_offset uses.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/sc_offset_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.detect import stackcheck_offset


def prog(name, decls, body):
    return (f"program {name};\n{decls}\nprocedure F; far;\nbegin\n{body}\nend;\n"
            f"begin\n  F;\nend.\n")


SOURCES = {
    "SCMIN": prog("SCMIN", "var W: Word;", "  asm\n    mov ax, 1\n  end;\n  W := W + 1;"),
    "SCWLN": prog("SCWLN", "var W: Word;", "  WriteLn('hi');\n  W := W + 1;"),
    "SCFILE": prog("SCFILE", "var TF: Text; W: Word;",
                   "  Assign(TF, 'x');\n  Rewrite(TF);\n  WriteLn(TF, 'x', 42);\n"
                   "  Close(TF);\n  W := W + 1;"),
    "SCSTR": prog("SCSTR", "var S, T: string; W: Word;",
                  "  S := 'abcdef';\n  T := Copy(S, 2, 3) + '!';\n"
                  "  W := Length(T) + Pos('c', S);\n  Delete(S, 1, 1);\n  Insert('z', S, 1);"),
    "SCVAL": prog("SCVAL", "var S: string; I, C: Integer;",
                 "  ReadLn(S);\n  Val(S, I, C);\n  Str(I, S);\n  WriteLn(S, C);"),
    "SCRND": prog("SCRND", "var I: Integer;",
                 "  Randomize;\n  I := Random(100);\n  WriteLn(I);"),
}

out = dosbox.compile_all("7.01", SOURCES, timeout=600)
for name in SOURCES:
    exe = out.get(name + ".EXE")
    if exe is None:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(f"{name}: REJECTED", [ln.strip() for ln in log.splitlines() if "rror" in ln][:3])
        continue
    Path(f"build/tmp/{name}.EXE").write_bytes(exe)
    print(f"{name}: {len(exe)} bytes, StackCheck -> "
          f"{hex(stackcheck_offset(exe)) if stackcheck_offset(exe) is not None else None}")
print("SC-OFFSET-PROBE-OK")
