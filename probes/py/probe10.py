"""Probe TP 7.0 round 10: locate the Error 124 (statement part too large) limit.

Each source is one asm statement sized along a single axis:
  PxxK = packed db lines: bytes+items high, few lines, moderate chars
  NxxK = nop per line: lines+bytes/items high, chars proportional
  CMT  = nops with long comments: source chars high, bytes/lines low
  S350 = 60-char string db lines: bytes high, items/lines low
  W11K = dw items: 2 bytes each, items+lines high
The pass/fail pattern identifies which axis trips Error 124 first.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402


def packed_db(key: str, total_bytes: int) -> str:
    per_line = 15
    n_lines = total_bytes // per_line
    body = "\n".join("    db " + ", ".join(["00h"] * per_line) for _ in range(n_lines))
    return f"program {key};\nbegin\n  asm\n{body}\n  end;\nend.\n"


def nops(key: str, count: int, pad: str = "") -> str:
    line = "    nop" + (f" {{ {pad} }}" if pad else "") + "\n"
    return f"program {key};\nbegin\n  asm\n" + line * count + "  end;\nend.\n"


def strings_db(key: str, count: int) -> str:
    lit = "'" + "x" * 60 + "'"
    body = "\n".join(f"    db 00h, {lit}" for _ in range(count))
    return f"program {key};\nbegin\n  asm\n{body}\n  end;\nend.\n"


def words(key: str, count: int) -> str:
    body = "\n".join("    dw 1234h" for _ in range(count))
    return f"program {key};\nbegin\n  asm\n{body}\n  end;\nend.\n"


SRCS = {
    "P22K": packed_db("P22K", 22000),
    "P30K": packed_db("P30K", 30000),
    "P50K": packed_db("P50K", 50000),
    "N08K": nops("N08K", 8000),
    "N10K": nops("N10K", 10000),
    "N20K": nops("N20K", 20000),
    "CMT25": nops("CMT25", 2500, "0" * 76),
    "S350": strings_db("S350", 400),
    "W11K": words("W11K", 11000),
}


def main():
    out = dosbox.compile_all("7.0", SRCS, timeout=900)
    for key in SRCS:
        ok = f"{key}.EXE" in out
        src = SRCS[key]
        body = src.split("  asm\n", 1)[1].rsplit("\n  end;", 1)[0]
        stats = (f"lines={body.count(chr(10))} chars={len(src)}")
        if not ok:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l.strip() for l in log.splitlines() if "Error" in l]
            where = err[:2] or [log[-200:].replace("\n", " | ")]
            print(f"FAIL {key:5s} {stats}  {where}")
        else:
            print(f"OK   {key:5s} {stats}")


if __name__ == "__main__":
    main()
