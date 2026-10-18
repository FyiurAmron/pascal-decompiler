"""Probe TP 7.0 assembler round 5: equ/offset forms for numeric targets."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402

FORMS = [
    ("t01", "  @T equ 0B189h\n", "je @T"),
    ("t02", "  @T equ 0B189h\n", "jmp @T"),
    ("t03", "  @T equ 0B189h\n", "call @T"),
    ("t04", "", "je offset 0B189h"),
    ("t05", "", "call offset 1234h"),
    ("t06", "", "jz 0B189h"),
    ("t07", "", "js 0B189h"),
    ("t08", "", "ja 0B189h"),
    ("t09", "", "jmp word ptr [0B189h]"),
    ("t10", "", "call word ptr [0B189h]"),
]


def main():
    srcs = {}
    for name, decl, insn in FORMS:
        srcs[name.upper()] = (
            f"program {name.upper()};\nbegin\n  asm\n{decl}"
            f"    nop\n    {insn}\n    nop\n  end;\nend.\n"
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
