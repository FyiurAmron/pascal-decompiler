"""Probe TP 7.0 assembler round 3: out-of-block jump syntax, cross-block labels."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402

FORMS = [
    ("r01", "", "je near ptr 0B189h"),
    ("r02", "", "jmp near ptr 0B189h"),
    ("r03", "", "call 1234h"),
    ("r04", "", "call near ptr 1234h"),
    ("r05", "", "je 04000h"),
    ("r06", "{$G+}\n", "outsw"),
    ("r07", "{$G+}\n", "outsw word ptr [si], dx"),
    ("r08", "", "call 0AACCh"),
]

CROSS = (
    "program R09;\nbegin\n"
    "  asm\n    je @L0010\n  end;\n"
    "  asm\n  @L0010:\n    nop\n  end;\n"
    "end.\n"
)
SAME = (
    "program R10;\nbegin\n"
    "  asm\n    je @L0010\n    nop\n  @L0010:\n    nop\n  end;\n"
    "end.\n"
)


def main():
    srcs = {}
    for name, directive, insn in FORMS:
        srcs[name.upper()] = (
            f"program {name.upper()};\n{directive}begin\n  asm\n    nop\n    "
            f"{insn}\n    nop\n  end;\nend.\n"
        )
    srcs["R09"] = CROSS
    srcs["R10"] = SAME
    out = dosbox.compile_all("7.0", srcs, timeout=300)
    for name, directive, insn in FORMS:
        key = name.upper()
        if f"{key}.EXE" in out:
            print(f"OK   {name} {directive.strip():5} | {insn}")
        else:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l.strip() for l in log.splitlines() if "Error" in l]
            print(f"FAIL {name} {directive.strip():5} | {insn}\n     {err[:2]}")
    for key, desc in (("R09", "cross-asm-block label reference"),
                      ("R10", "same-block label reference")):
        if f"{key}.EXE" in out:
            print(f"OK   {key} | {desc}")
        else:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l.strip() for l in log.splitlines() if "Error" in l]
            print(f"FAIL {key} | {desc}\n     {err[:3]}")


if __name__ == "__main__":
    main()
