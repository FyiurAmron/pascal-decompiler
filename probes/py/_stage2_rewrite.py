"""Splice the stage-2 table-driven driver into _span_shapes.

Reads tpdecomp/unit_reconstruct.py, replaces the old scan loop
(from `pos = 0` through the loop tail `pos += 1` just before the
forward-goto fixup) with build/tmp/stage2_newcode.txt verbatim.
Aborts without writing unless every anchor matches exactly once.
Applied one-shot: the anchors are consumed in the current tree, so
a rerun aborts. Kept `_`-prefixed so the sweep runner never executes
it - it rewrites tracked source when its anchors ever match again.
Usage: python3 probes/py/_stage2_rewrite.py  (cwd = repo root)
"""
import sys
from pathlib import Path

SRC = Path("tpdecomp/unit_reconstruct.py")
NEW = Path("build/tmp/stage2_newcode.txt")

START = "    pos = 0\n    while pos < len(instructions):\n"
END = "        pos += 1\n    starts = set(found.flats) | set(found.conds) | set(found.ors)"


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
    # Keep the trailing `starts = ...` line that END consumed.
    out = head + newcode + "    starts = set(found.flats) | set(found.conds) | set(found.ors)" + tail
    compile(out, str(SRC), "exec")
    SRC.write_text(out)
    print(f"spliced {len(newcode.splitlines())} new lines")


if __name__ == "__main__":
    sys.exit(main())
