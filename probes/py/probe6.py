"""Probe TP 7.0 assembler round 6: Pascal const as branch target, org."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402

FORMS = [
    ("u01", "const T = 0B189h;\n", "je T"),
    ("u02", "const T = 0B189h;\n", "jmp T"),
    ("u03", "const T = 0B189h;\n", "call T"),
    ("u04", "", "jmp short @L0010"),
    ("u05", "", "org 100h"),
    ("u06", "", "db 0EBh, 0FEh"),
]


def main():
    srcs = {}
    for name, decl, insn in FORMS:
        srcs[name.upper()] = (
            f"program {name.upper()};\n{decl}begin\n  asm\n"
            f"    nop\n    {insn}\n    nop\n"
            + ("  @L0010:\n    nop\n" if "L0010" in insn or "org" in insn else "")
            + "  end;\nend.\n"
        )
    out = dosbox.compile_all("7.0", srcs, timeout=300)
    for name, decl, insn in FORMS:
        key = name.upper()
        if f"{key}.EXE" in out:
            print(f"OK   {name} | {decl.strip()} | {insn}")
        else:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l.strip() for l in log.splitlines() if "Error" in l]
            print(f"FAIL {name} | {decl.strip()} | {insn}\n     {err[:2]}")


if __name__ == "__main__":
    main()
