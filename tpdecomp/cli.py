from __future__ import annotations

import argparse
import sys

from .detect import detect
from .reconstruct import reconstruct


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tpdecomp", description=__doc__)
    ap.add_argument("input", help="EXE or TPU file produced by Turbo Pascal 5.5 / 7.0")
    ap.add_argument("-o", "--output", help="write PAS here (default: stdout)")
    ap.add_argument("--detect", action="store_true", help="only print kind/version")
    a = ap.parse_args(argv)
    data = open(a.input, "rb").read()
    if a.detect:
        art = detect(data)
        print(f"{art.kind} version={art.version} verified={art.verified} ({art.detail})")
        return 0
    try:
        text = reconstruct(data, a.input)
    except NotImplementedError as e:
        print(f"tpdecomp: {e}", file=sys.stderr)
        return 2
    if a.output:
        with open(a.output, "w", encoding="latin1", newline="\n") as stream:
            stream.write(text)
    else:
        sys.stdout.buffer.write(text.encode("latin1"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
