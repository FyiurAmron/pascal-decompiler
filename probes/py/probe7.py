"""Probe TP 7.0 assembler round 7: corrected Pascal const hex, jmp short direction."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402

FORMS = [
    ("v01", "const T = $B189;\n", "je T"),
    ("v02", "const T = $B189;\n", "jmp T"),
    ("v03", "const T = $B189;\n", "call T"),
    ("v04", "", "back"),          # jmp short to earlier label
    ("v05", "", "jmp near ptr @L0010"),
]


def main():
    srcs = {}
    for name, decl, insn in FORMS:
        if insn == "back":
            body = ("    nop\n  @L0010:\n    nop\n"
                    "    jmp short @L0010\n    nop\n")
        else:
            body = f"    nop\n    {insn}\n    nop\n  @L0010:\n    nop\n"
        srcs[name.upper()] = (
            f"program {name.upper()};\n{decl}begin\n  asm\n{body}  end;\nend.\n"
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
