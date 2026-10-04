from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .detect import detect
from .project import reconstruct_bundle
from .reconstruct import reconstruct
from .tpu import load_system_symbols


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tpdecomp", description=__doc__)
    ap.add_argument("input", help="EXE or TPU file produced by Turbo Pascal 5.5 / 7.0")
    ap.add_argument("-o", "--output", help="write PAS here (default: stdout)")
    ap.add_argument("--project-dir", help="write a multi-file TP 7.0 project bundle here")
    ap.add_argument("--system-names", action="store_true",
                    help="name TP 7.0 System calls from the bundled symbols (comments only)")
    ap.add_argument("--detect", action="store_true", help="only print kind/version")
    a = ap.parse_args(argv)
    data = open(a.input, "rb").read()
    if a.detect:
        art = detect(data)
        print(f"{art.kind} version={art.version} verified={art.verified} ({art.detail})")
        return 0
    if a.project_dir and a.output:
        ap.error("--project-dir and --output cannot be combined")
    symbols = load_system_symbols() if a.system_names else None
    try:
        if a.project_dir:
            files = reconstruct_bundle(data, a.input, far_names=symbols)
            directory = Path(a.project_dir)
            directory.mkdir(parents=True, exist_ok=True)
            for filename, contents in files.items():
                path = directory / filename
                if isinstance(contents, bytes):
                    path.write_bytes(contents)
                else:
                    path.write_text(contents, newline="\n")
            return 0
        text = reconstruct(data, a.input, far_names=symbols)
    except (NotImplementedError, ValueError) as e:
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
