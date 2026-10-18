"""Probe TP 7.0 round 12: Error 124 calibration.

Established in probe10/11: metric = asm_bytes + 1.5*asm_lines, T in
(32757.5, 32760]; comment lines/chars are free. This round:
  M2A/M3B = is the limit per asm STATEMENT (splitting viable) or cumulative?
  HEXB    = control: 1900*15 hex db lines, metric 31350 -> must pass
  LBLK    = HEXB + 700 label lines: fails iff label cost >= 0.514
  LBLB    = HEXB + 350 label lines: fails iff label cost >= 2.53
  STRA    = 517 lines of 60-byte string db (31000 bytes): fails iff
            string literal chars cost >= ~0.032 each
  BRAN    = HEXB + 250 (jmp + label) pairs: fails iff branch fixup + label
            cost >= 0.64 per pair
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402


def wrap(body: str) -> str:
    return f"begin\n  asm\n{body}\n  end;\nend.\n"


def packed_db(total_bytes: int) -> str:
    per_line = 15
    n = total_bytes // per_line
    return "\n".join("    db " + ", ".join(["00h"] * per_line) for _ in range(n))


def hex_lines(n: int) -> str:
    return packed_db(n * 15)


def label_lines(k: int) -> str:
    return "\n".join(f"  @L{i:04X}:" for i in range(k))


def str_lines(n: int) -> str:
    lit = "'" + "x" * 59 + "'"
    return "\n".join(f"    db 3Bh, {lit}" for _ in range(n))


def jmp_pairs(n: int) -> str:
    out = []
    for i in range(n):
        out.append(f"    jmp @L{i:04X}")
        out.append(f"  @L{i:04X}:")
    return "\n".join(out)


def prog(key: str, *bodies: str) -> str:
    return f"program {key};\n" + wrap("\n".join(b for b in bodies if b))


SRCS = {
    # per-statement vs cumulative: each statement ~22000 metric, total 60000+ bytes
    "M2A": prog("M2A", packed_db(20000), packed_db(20000)),
    "M3B": prog("M3B", packed_db(20000), packed_db(20000), packed_db(20000)),
    # controls / marginal costs (all built on the 31350-metric base)
    "HEXB": prog("HEXB", hex_lines(1900)),
    "LBLK": prog("LBLK", hex_lines(1900), label_lines(700)),
    "LBLB": prog("LBLB", hex_lines(1900), label_lines(350)),
    "STRA": prog("STRA", str_lines(517)),
    "BRAN": prog("BRAN", hex_lines(1900), jmp_pairs(250)),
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
