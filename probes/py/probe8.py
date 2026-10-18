"""Probe TP 7.0 assembler round 8: cwd/cbw rename, plain jmp label, label before db."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402

FORMS = [
    ("w01", "", "cwd"),
    ("w02", "", "cbw"),
    ("w03", "", "jmp @L0010"),
    ("w04", "", "call @L0010"),
    ("w05", "", "je @L0010"),
]
# label immediately before db items (split record at a branch target)
DB_LABEL = (
    "program W06;\nbegin\n  asm\n"
    "    nop\n    je @L0005\n"
    "    db 01h, 02h\n"
    "  @L0005:\n    db 03h, 04h\n"
    "    nop\n  end;\nend.\n"
)


def main():
    srcs = {}
    for name, decl, insn in FORMS:
        srcs[name.upper()] = (
            f"program {name.upper()};\n{decl}begin\n  asm\n"
            f"    nop\n    {insn}\n    nop\n  @L0010:\n    nop\n  end;\nend.\n"
        )
    srcs["W06"] = DB_LABEL
    out = dosbox.compile_all("7.0", srcs, timeout=300)
    for name, decl, insn in FORMS:
        key = name.upper()
        if f"{key}.EXE" in out:
            print(f"OK   {name} | {insn}")
        else:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l.strip() for l in log.splitlines() if "Error" in l]
            print(f"FAIL {name} | {insn}\n     {err[:2]}")
    if "W06.EXE" in out:
        print("OK   w06 | label before db items")
        # byte check: je @L0005 over db01,02 -> 74 04 then 01 02 03 04
        exe = out["W06.EXE"]
        print("     exe bytes present:", b"\x74\x04\x01\x02\x03\x04" in exe
              or b"\x01\x02\x03\x04" in exe)
    else:
        log = out.get("W06.LOG", b"").decode("latin1", "replace")
        err = [l.strip() for l in log.splitlines() if "Error" in l]
        print(f"FAIL w06 | label before db items\n     {err[:3]}")


if __name__ == "__main__":
    main()
