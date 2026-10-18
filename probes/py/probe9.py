"""Probe TP 7.0 assembler round 9: block-edge labels, loopne, in/out dx,
aam hex operand, shift encoding gate, misc mnemonics, segment overrides."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402

SRCS = {
    # trailing label: last line of the asm block, target of a forward jmp
    "Y01": "program Y01;\nbegin\n  asm\n"
           "    nop\n    jmp @LF5C2\n    nop\n    nop\n  @LF5C2:\n  end;\nend.\n",
    # label as first line of the asm block, target of a backward jmp
    "Y02": "program Y02;\nbegin\n  asm\n"
           "  @L0000:\n    nop\n    jmp @L0000\n  end;\nend.\n",
    # loopne with a label target
    "Y03": "program Y03;\nbegin\n  asm\n"
           "  @L0002:\n    nop\n    loopne @L0002\n  end;\nend.\n",
    "Y04": "program Y04;\nbegin\n  asm\n    in ax, dx\n  end;\nend.\n",
    "Y05": "program Y05;\nbegin\n  asm\n    out dx, ax\n  end;\nend.\n",
    # aam with a hex operand -> must assemble to D4 12
    "Y06": "program Y06;\nbegin\n  asm\n    aam 12h\n  end;\nend.\n",
    # shl ax, 1 under default directives -> must assemble to D1 E0 (8086 form)
    "Y07": "program Y07;\nbegin\n  asm\n    shl ax, 1\n  end;\nend.\n",
    # shl ax, 4 needs the 186 C1 form -> expected to fail without {$G+}
    "Y08": "program Y08;\nbegin\n  asm\n    shl ax, 4\n  end;\nend.\n",
    # remaining unprobed mnemonics seen in the real listings, one per line
    "Y09": "program Y09;\nbegin\n  asm\n"
           "    pushf\n    popf\n    sahf\n    clc\n    cld\n    cli\n    cmc\n"
           "    stc\n    sti\n    adc ax, bx\n    test ax, ax\n"
           "    lea ax, [bx + si]\n    les di, [bx]\n    aam\n    ret\n"
           "    loop @L0010\n    nop\n  @L0010:\n    nop\n  end;\nend.\n",
    # segment overrides spelled as operands -> prefix bytes must come back
    "Y10": "program Y10;\nbegin\n  asm\n"
           "    mov ax, word ptr es:[bx]\n    mov ax, word ptr ss:[bp + 2]\n"
           "    mov ax, word ptr ds:[0100h]\n    mov ax, word ptr cs:[bx]\n"
           "  end;\nend.\n",
}
EXPECT_OK = [k for k in SRCS if k != "Y08"]


def main():
    out = dosbox.compile_all("7.0", SRCS, timeout=300)
    for key in SRCS:
        ok = f"{key}.EXE" in out
        verdict = "OK  " if ok else "FAIL"
        if key == "Y08":
            verdict = "OK  (rejected as expected)" if not ok else "UNEXPECTED-ACCEPT"
        print(f"{verdict} {key}")
        if not ok:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l.rstrip() for l in log.splitlines() if "Error" in l or "error" in l]
            print("     ", err[:3] if err else log[-300:].replace("\n", " | "))
    # byte checks
    def has(key, pattern):
        exe = out.get(f"{key}.EXE", b"")
        print(f"     {key} bytes {pattern.hex(' ')} present: {pattern in exe}")
    has("Y06", b"\xd4\x12")
    has("Y07", b"\xd1\xe0")
    has("Y10", b"\x26\x8b\x07")
    has("Y10", b"\x36\x8b\x46\x02")


if __name__ == "__main__":
    main()
