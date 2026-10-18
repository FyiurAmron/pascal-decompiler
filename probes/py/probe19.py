"""Probe TP 7.0 round 19: pin the close-time overhead and the
per-opcode backward-ref charge.

Close overhead c (added at the routine `end;` check):
  C1976..C1984 = 1976..1984 packed db lines (metric 32514.0 ..
  32736.0). C1985 (32752.5) already fails (probe18), so the
  largest passing Ck pins c into [32760-metric(fail),
  32760-metric(pass)).

Backward-ref charge by opcode (self-jump pairs on a HEXB base of
31350, each pair = label line 3 + jump line 3.5/5.5):
  PJP200 = 200 jp  self-jump pairs (charged -> fail at ~2235;
           uncharged -> 32650, passes)
  PJL200 = 200 jle self-jump pairs (same arithmetic)
  PJE200 = 200 je  self-jump pairs (control: je is charged by
           the OTCHLAN fit, must fail at ~2235)
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402

DB_LINE = "    db " + ", ".join(["00h"] * 15)   # 15 bytes + 1.5 = 16.5

SRCS = {}
for n in range(1976, 1985):
    body = "\n".join([DB_LINE] * n)
    SRCS[f"C{n}"] = (f"program C{n};\nprocedure _P;\nbegin\n  asm\n"
                     + body + "\n  end;\nend;\nbegin\n  _P;\nend.\n")

HEXB = "\n".join("    db " + ", ".join(["0AAh"] * 15)
                 for _ in range(1900))          # metric 31350


def self_jumps(n: int, mnem: str) -> str:
    out = []
    for i in range(1, n + 1):
        out.append(f"  @L{i:04d}:")
        out.append(f"    {mnem} @L{i:04d}")
    return "\n".join(out)


for key, mnem in (("PJP200", "jp"), ("PJL200", "jle"), ("PJE200", "je")):
    SRCS[key] = (f"program {key};\nbegin\n  asm\n{HEXB}\n"
                 + self_jumps(200, mnem) + "\n  end;\nend.\n")

for key in SRCS:
    print(key, "built")


def main():
    out = dosbox.compile_all("7.0", SRCS, timeout=900)
    for key in SRCS:
        if f"{key}.EXE" in out:
            print(f"OK   {key}")
            continue
        log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
        err = [l.strip() for l in log.splitlines() if "Error" in l]
        print(f"FAIL {key:6s} {err[:2]}")


if __name__ == "__main__":
    main()
