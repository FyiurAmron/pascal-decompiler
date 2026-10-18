"""Probe TP 7.0 round 18: locate the Error 124 charge made at statement close.

OTCHLAN statement _C0 fails at the routine's `end;` while no content line
crosses the modeled limit (max 32700 < 32760, and a content crossing is
reported at its own line - cf. P30K, which fails at the exact crossing db
line). So >= 60 units are added when the statement part closes. The content
features TPC can see are bytes / lines / label defs / label refs; bytes,
lines, defs and forward refs are pinned per-line by probes 10-16, and
BOMBKI _C0 (32703) passes where OTCHLAN _C0 (32700) fails -> the term must
track backward refs (5 vs 50).

Every source below stays under the per-line limit on purpose; if a close
charge pushes the total to >= 32760 the error must show up at `end;` (a
per-line charge instead would show up mid-asm on a jmp/jne line):

  C1985   32752.5, no refs           fails only if a constant >= 7.5 is added
  JNB35   32742.5, 35 backward jmp    close 2/rev -> 32812 fail; 1 -> 32777
                                      fail; 0.5 -> 32760 fail; less passes
  JNB10   32742.5, 10 backward jmp    2/rev -> 32762 fail; 1 -> 32752 pass
                                      (separates 1 from 2 per backward ref)
  JNB100  32738.5, 100 backward jmp   fails when the charge is >= 0.215/rev
  JNC35   32742.5, 35 backward jne    like JNB35 but conditional
  JNC10   32742.5, 10 backward jne    like JNB10 but conditional
JNB vs JNC separates "every backward ref" from "backward conditionals only".
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox  # noqa: E402

DB_LINE = "    db " + ", ".join(["00h"] * 15)   # 15 bytes + 1.5 = 16.5


def build(key: str, n_db: int, n_pair: int, mnemonic: str, n_nop: int) -> tuple:
    body = [DB_LINE] * n_db
    metric = n_db * 16.5
    for n in range(1, n_pair + 1):
        body.append(f"  @L{n:04d}:")
        body.append(f"    {mnemonic} @L{n:04d}")
        metric += 3.0 + 3.5                     # label line, 2-byte jump line
    body += ["    nop"] * n_nop
    metric += n_nop * 2.5
    src = (f"program {key};\nprocedure _P;\nbegin\n  asm\n"
           + "\n".join(body) + "\n  end;\nend;\nbegin\n  _P;\nend.\n")
    return src, metric


CASES = (
    ("C1985", 1985, 0, "jmp", 0),
    ("JNB35", 1970, 35, "jmp", 4),
    ("JNB10", 1980, 10, "jmp", 3),
    ("JNB100", 1944, 100, "jmp", 5),
    ("JNC35", 1970, 35, "jne", 4),
    ("JNC10", 1980, 10, "jne", 3),
)

SRCS = {}
for key, n_db, n_pair, mnem, n_nop in CASES:
    SRCS[key], m = build(key, n_db, n_pair, mnem, n_nop)
    print(f"{key:7s} per-line metric: {m:.1f}  (margin {32760 - m:.1f})")


def main():
    out = dosbox.compile_all("7.0", SRCS, timeout=900)
    for key in SRCS:
        if f"{key}.EXE" in out:
            print(f"OK   {key}")
            continue
        log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
        err = [l.strip() for l in log.splitlines() if "Error" in l]
        print(f"FAIL {key:7s} {err[:2]}")


if __name__ == "__main__":
    main()
