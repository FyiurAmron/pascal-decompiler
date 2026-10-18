"""Compute the Error 124 metric for a full listing, line by line.

metric = bytes + 1.5*lines + 1.5*label_defs + 2*forward_refs
(only non-comment lines count; forward = target defined later).
Prints crossings of 32760 and totals.
"""
import re
import sys
from pathlib import Path


def strip_c(s: str) -> str:
    s = re.sub(r"\{[^}]*\}", "", s)
    return re.sub(r"//.*$", "", s).strip()


def analyse(path: str) -> None:
    raw = Path(path).read_text(encoding="utf-8").splitlines()
    cleaned = [strip_c(s) for s in raw]
    def_pos: dict = {}
    for idx, s in enumerate(cleaned):
        m = re.match(r"^(@[A-Za-z0-9_]+):$", s)
        if m:
            def_pos[m.group(1)] = idx
    mval = 0.0
    crossings = []
    total_bytes = 0
    for idx, s in enumerate(cleaned):
        if not s:
            continue
        if s.startswith("db "):
            # count data bytes: items are 0xxh or 'chars'(+quotes/commas)
            body = s[3:]
            nb = 0
            for item in body.split(", "):
                if item.startswith("'"):
                    nb += len(item) - 2  # quotes are not emitted
                else:
                    nb += 1
            mval += nb + 1.5
            total_bytes += nb
        elif re.match(r"^@[A-Za-z0-9_]+:$", s):
            mval += 1.5 + 1.5
        else:
            # instruction line (or program/begin/asm/end; header lines)
            if re.match(r"^(j|call|loop)", s) or " @" in s or s.endswith(":"):
                pass
            mval += 1.5
            # forward refs
            if re.match(r"^(program|begin|end)", s):
                continue
            for t in re.findall(r"@[A-Za-z0-9_]+", s):
                if t not in def_pos or def_pos[t] > idx:
                    mval += 2
                    total_bytes += 0
        if s.startswith("db "):
            pass
        if mval >= 32760 and (not crossings or crossings[-1][1] != True):
            crossings.append((idx + 1, True))
        elif mval < 32760 and crossings and crossings[-1][1] == True:
            crossings.append((idx + 1, False))
    print(f"{path}: total_metric={mval} total_bytes={total_bytes} lines={len(raw)}")
    for line, flag in crossings[:10]:
        print(f"  {'CROSS' if flag else 'under'} at line {line}")


for p in sys.argv[1:]:
    analyse(p)
