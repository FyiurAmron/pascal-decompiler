"""Probe TP 7.0 round 13: does the Error 124 metric reset per asm STATEMENT?

probe12's prog() accidentally put every body in one asm block (M2A then
reproduced P30K exactly). This round emits genuinely separate statements:

  M2S = two asm statements x 19995 packed db bytes (metric ~22000 each,
        39990 bytes total -> passes only if the limit is per statement)
  M3S = three asm statements x 19995 bytes (59985 bytes total)
  M4S = four asm statements x 19995 bytes (79980 bytes total, likely
        exceeds the 64K code segment -> expect a different error if any)

Metric from probe10/12: bytes + 1.5*lines + 1.5*label_defs +
2*label_refs, threshold 32760; comment lines free.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402


def packed_db(total_bytes: int) -> str:
    per_line = 15
    n = total_bytes // per_line
    return "\n".join("    db " + ", ".join(["00h"] * per_line) for _ in range(n))


def stmts(key: str, count: int) -> str:
    body = "\n".join(f"  asm\n{packed_db(19995)}\n  end;" for _ in range(count))
    return f"program {key};\nbegin\n{body}\nend.\n"


SRCS = {
    "M2S": stmts("M2S", 2),
    "M3S": stmts("M3S", 3),
    "M4S": stmts("M4S", 4),
}


def main():
    out = dosbox.compile_all("7.0", SRCS, timeout=900)
    for key in SRCS:
        if f"{key}.EXE" in out:
            print(f"OK   {key}")
        else:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l.strip() for l in log.splitlines() if "Error" in l]
            print(f"FAIL {key}  {err[:2]}")


if __name__ == "__main__":
    main()
