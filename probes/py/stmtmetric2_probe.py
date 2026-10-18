"""Probe (TODO item 4), series 2: pin the Error 124 metric terms for
Pascal statements and for asm-block wrapper lines.

Series 1: `G := N` (7 emitted bytes) fails at the 2719th statement
in every size tried, so one statement costs about 12.05 metric units:
7 bytes + 1.5 per line leaves ~3.55 unexplained. Series 2 separates
the byte term from the fixed term with a 10-byte statement
(`GL := 100000`, C7 05 imm16 imm32) and measures the `asm`/`end;`
wrapper lines with repeated one-instruction blocks.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox

HEAD = "program {key};\n{{$S-}}\nvar G: Word;\n    GL: LongInt;\nprocedure P;\nbegin\n"


def long_stmts(key, count):
    body = "\n".join(f"  GL := {100000 + n};" for n in range(count))
    return HEAD.format(key=key) + body + "\nend;\nbegin\n  P;\nend.\n"


def asm_blocks(key, count):
    body = "\n".join("  asm\n    nop\n  end;" for _ in range(count))
    return HEAD.format(key=key) + body + "\nend;\nbegin\n  P;\nend.\n"


def word_stmts(key, count):
    body = "\n".join(f"  G := {n % 100 + 1};" for n in range(count))
    return HEAD.format(key=key) + body + "\nend;\nbegin\n  P;\nend.\n"


SRCS = {
    "L2100": long_stmts("L2100", 2100),
    "L2176": long_stmts("L2176", 2176),
    "L2177": long_stmts("L2177", 2177),
    "L2185": long_stmts("L2185", 2185),
    "L2850": long_stmts("L2850", 2850),
    "W2718": word_stmts("W2718", 2718),
    "B5950": asm_blocks("B5950", 5950),
    "B5960": asm_blocks("B5960", 5960),
    "B13100": asm_blocks("B13100", 13100),
}

out = dosbox.compile_all("7.0", SRCS, timeout=1800)
for key in SRCS:
    exe = out.get(f"{key}.EXE")
    if exe is None:
        log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
        err = [l.strip() for l in log.splitlines() if "Error" in l]
        print(f"FAIL {key:7s} {err[:1] or [log[-160:].replace(chr(10), ' | ')]}")
    else:
        print(f"OK   {key:7s}")
