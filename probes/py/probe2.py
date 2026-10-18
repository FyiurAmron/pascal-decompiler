"""Probe TP 7.0 assembler round 2: directives, numeric jumps, rewrites."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402

# (label, source-body-with-directive, expected raw byte substring to find in EXE)
FORMS = [
    ("q01", "", "je near 0B189h", None),
    ("q02", "", "jmp 0B189h", None),
    ("q03", "", "jne 04000h", None),
    ("q04", "", "je @1\n    nop\n  @1:", None),
    ("q05", "{$G+}\n", "push 0FFFFh", "68 ff ff"),
    ("q06", "{$G+}\n", "outsw dx, word ptr [si]", "6f"),
    ("q07", "{$G+}\n", "bound dx, dword ptr [bp + si]", "62"),
    ("q08", "{$G+}\n", "lldt word ptr [bx + si - 73h]", "0f 00"),
    ("q09", "{$N+}\n", "fadd qword ptr [bx + si]", None),
    ("q10", "{$N+}\n", "ficom dword ptr [7400h]", None),
    ("q11", "{$N+}\n", "fsub dword ptr [bp + 570Eh]", None),
    ("q12", "", "int 3", "cc"),
    ("q13", "{$G+}\n", "cdq", None),
    ("q14", "{$G+}\n", "salc", None),
    ("q15", "{$G+}\n", "cwde", None),
    ("q16", "", "lds si, [bp + 4]", "c5 75 04"),
    ("q17", "", "lds si, dword ptr [bp + 4]", "c5 75 04"),
    ("q18", "", "stosb", "aa"),
    ("q19", "", "rep movsb", "f3 a4"),
    ("q20", "", "movsw", "a5"),
    ("q21", "", "cmpsw", "a7"),
    ("q22", "", "lodsb", "ac"),
    ("q23", "", "scasb", "ae"),
    ("q24", "", "jmp 0FFFFEEB0h", None),
    ("q25", "", "loopne 0B99Ch", None),
    ("q26", "", "je 0B189h", None),
    ("q27", "{$G+}\n", "je 0B189h", None),
    ("q28", "", "xchg cx, ax", "91"),
    ("q29", "", "aam 1", None),
    ("q30", "", "jmp 0AACCh", None),
]


def main():
    srcs = {}
    for name, directive, insn, _ in FORMS:
        srcs[name.upper()] = (
            f"program {name.upper()};\n{directive}begin\n  asm\n    nop\n    "
            + insn.replace("\n    ", "\n    ")
            + "\n    nop\n  end;\nend.\n"
        )
    out = dosbox.compile_all("7.0", srcs, timeout=300)
    for name, directive, insn, needle in FORMS:
        key = name.upper()
        exe = out.get(f"{key}.EXE")
        if exe is None:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l.strip() for l in log.splitlines() if "Error" in l]
            print(f"FAIL {name} {directive.strip():5} | {insn.splitlines()[0]}\n     {err[:2]}")
            continue
        if needle:
            hit = needle in exe.hex(" ")
            print(f"OK   {name} {directive.strip():5} | {insn.splitlines()[0]}"
                  f"  bytes={'YES' if hit else 'NO (' + needle + ' missing)'}")
        else:
            print(f"OK   {name} {directive.strip():5} | {insn.splitlines()[0]}")


if __name__ == "__main__":
    main()
