"""Splice the stage-10 shared-driver rows into _body_items.

Replaces the nine simple-scan loops (random through byte
chain) with attempt closures plus one _drive_scan call.
Aborts without writing unless every anchor matches exactly
once. Applied one-shot: the anchors are consumed in the current
tree, so a rerun aborts. Kept `_`-prefixed so the sweep runner
never executes it - it rewrites tracked source when its anchors
ever match again.
Usage: python3 probes/py/_stage10_rewrite.py (repo root)
"""
import sys
from pathlib import Path

SRC = Path("tpdecomp/reconstruct.py")
NEW = Path("build/tmp/stage10_newcode.txt")

START = """    if helpers is not None and var_names is not None:
        for n in range(len(split.body)):
            first = split.body[n].addr
            if first in consumed:
                continue
            got = random_call(split.body, n, helpers)
"""
END = """            if cost != length or any(addr in labels for addr in taken[1:]):
                continue
            arith_sites[first] = rendered
            consumed.update(taken)
    # Then-only numeric ifs (see num_cond): headers with a join past
"""


def main() -> None:
    text = SRC.read_text()
    newcode = NEW.read_text()
    if not newcode.endswith("\n"):
        raise SystemExit("new code must end with a newline")
    if text.count(START) != 1:
        raise SystemExit(f"start anchor matches {text.count(START)}x, want 1")
    if text.count(END) != 1:
        raise SystemExit(f"end anchor matches {text.count(END)}x, want 1")
    head, sep, _ = text.partition(START)
    assert sep == START
    tail = text.split(END, 1)[1]
    # Keep the trailing comment line that END consumed.
    out = head + newcode + "    # Then-only numeric ifs (see num_cond): headers with a join past\n" + tail
    compile(out, str(SRC), "exec")
    SRC.write_text(out)
    print(f"spliced {len(newcode.splitlines())} new lines")


if __name__ == "__main__":
    sys.exit(main())
