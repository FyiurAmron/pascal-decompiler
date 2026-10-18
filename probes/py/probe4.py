"""Probe TP 7.0 assembler round 4: $ forms, equ targets, reverse cross-block refs."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402

# (name, extra_decl, insn, wrap)
FORMS = [
    ("s01", "", "je $", "same"),
    ("s02", "", "je $+2", "same"),
    ("s03", "", "jmp $+2", "same"),
    ("s04", "@T equ 0B189h\n", "je @T", "same"),
    ("s05", "@T equ 0B189h\n", "jmp @T", "same"),
    ("s06", "@T equ 0B189h\n", "call @T", "same"),
    ("s07", "", "je near ptr @L0010", "fwd"),
    ("s08", "", "loop @L0010", "same"),
]

REV = (
    "program S09;\nbegin\n"
    "  asm\n  @L0010:\n    nop\n  end;\n"
    "  asm\n    je @L0010\n  end;\n"
    "end.\n"
)
FWDDEF = (
    "program S10;\nbegin\n"
    "  asm\n    je @L0020\n    nop\n  end;\n"
    "  asm\n  @L0020:\n    nop\n  end;\n"
    "end.\n"
)


def wrap(kind, decl, insn):
    body = "    nop\n    " + insn + "\n    nop\n"
    if kind == "fwd":
        body += "  @L0010:\n    nop\n"
    else:
        body += "  @L0010:\n    nop\n"
    return f"program {{n}};\n{decl}begin\n  asm\n{body}  end;\nend.\n"


def main():
    srcs = {}
    for name, decl, insn, kind in FORMS:
        srcs[name.upper()] = wrap(kind, decl, insn).format(n=name.upper())
    srcs["S09"] = REV
    srcs["S10"] = FWDDEF
    out = dosbox.compile_all("7.0", srcs, timeout=300)
    for name, decl, insn, kind in FORMS:
        key = name.upper()
        if f"{key}.EXE" in out:
            print(f"OK   {name} | {decl.strip()} | {insn}")
        else:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l.strip() for l in log.splitlines() if "Error" in l]
            print(f"FAIL {name} | {decl.strip()} | {insn}\n     {err[:2]}")
    for key, desc in (("S09", "label in earlier asm block"),
                      ("S10", "label in later asm block (fwd)")):
        if f"{key}.EXE" in out:
            print(f"OK   {key} | {desc}")
        else:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l.strip() for l in log.splitlines() if "Error" in l]
            print(f"FAIL {key} | {desc}\n     {err[:3]}")


if __name__ == "__main__":
    main()
