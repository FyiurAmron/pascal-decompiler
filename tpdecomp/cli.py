from __future__ import annotations

import argparse
import os
import re
import sys
import time
from pathlib import Path

from .detect import detect
from .extract_signatures_from_tpus import extract_signatures
from .project import reconstruct_bundle
from .reconstruct import code_ratio, reconstruct
from .tpu import load_system_symbols


_STDLIB_EQUIV = re.compile(r"documentation only: stdlib (\w+) equivalent")


def _report_ratio(filename: str, contents: str,
                   has_object: bool = False) -> None:
    """One per-unit decompiled/asm line metric on stderr (stdout stays PAS).

    A unit backed by a linked binary object says so next to its
    numbers: its PAS is a thin OMF wrapper, so 0 asm lines there
    must not read as fully decompiled. A documentation-only stub
    names the standard library it stands for.
    """
    pascal, asm = code_ratio(contents)
    total = pascal + asm
    share = 100.0 * pascal / total if total else 0.0
    marker = ""
    if has_object:
        marker = " [binary object]"
        match = _STDLIB_EQUIV.search(contents)
        if match:
            marker = f" [binary object, stdlib {match.group(1)} equivalent]"
    print(f"  {filename}: {pascal} pascal, {asm} asm ({share:.1f}% pas){marker}",
          file=sys.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tpdecomp", description=__doc__)
    ap.add_argument("input", help="EXE or TPU file produced by Turbo Pascal 5.5 / 7.0")
    ap.add_argument("-o", "--output", help="write PAS here (default: stdout)")
    ap.add_argument("-p", "--project-dir",
                      help="write a multi-file TP 7.0 project bundle here")
    ap.add_argument("-s", "--system-names", action="store_true",
                    help="name TP 7.0 System calls from the bundled symbols (comments only)")
    ap.add_argument("-d", "--detect", action="store_true",
                    help="only print kind/version")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="log phase timings to stderr (a one-line summary always goes there)")
    ap.add_argument("--force-extract-signatures", action="store_true",
                    help="re-extract library signatures instead of reusing the build cache")
    a = ap.parse_args(argv)
    data = open(a.input, "rb").read()
    if a.detect:
        art = detect(data)
        print(f"{art.kind} version={art.version} verified={art.verified} ({art.detail})")
        return 0
    if a.project_dir and a.output:
        ap.error("--project-dir and --output cannot be combined")
    symbols = load_system_symbols() if a.system_names else None
    start = time.monotonic()
    if a.force_extract_signatures:
        extract_signatures(force=True)
    if a.verbose:
        log = (lambda message: print(f"[{time.monotonic() - start:6.1f}s] {message}",
                                     file=sys.stderr))
        done = log
    else:
        log = (lambda message: print(".", end="", flush=True, file=sys.stderr))
        done = (lambda message: print(f"\n{message}", file=sys.stderr))
    name = os.path.basename(a.input)
    try:
        if a.project_dir:
            files = reconstruct_bundle(data, a.input, far_names=symbols,
                                       progress=log)
            directory = Path(a.project_dir)
            directory.mkdir(parents=True, exist_ok=True)
            for filename, contents in files.items():
                path = directory / filename
                if isinstance(contents, bytes):
                    path.write_bytes(contents)
                else:
                    path.write_text(contents, newline="\n")
            done(f"{name}: {len(files)} bundle files in {directory} in {time.monotonic() - start:.1f}s")
            for filename in sorted(files):
                if filename.endswith(".PAS"):
                    _report_ratio(filename, files[filename],
                                  has_object=filename[:-4] + ".OBJ" in files)
            return 0
        text = reconstruct(data, a.input, far_names=symbols, progress=log)
    except (NotImplementedError, ValueError) as e:
        if not a.verbose:
            print(file=sys.stderr)
        print(f"tpdecomp: {e}", file=sys.stderr)
        return 2
    if a.output:
        with open(a.output, "w", encoding="latin1", newline="\n") as stream:
            stream.write(text)
        done(f"{name}: {len(text.splitlines())} PAS lines in {a.output} in {time.monotonic() - start:.1f}s")
        _report_ratio(a.output, text)
    else:
        sys.stdout.buffer.write(text.encode("latin1"))
        done(f"{name}: {len(text.splitlines())} PAS lines on stdout in {time.monotonic() - start:.1f}s")
        _report_ratio("<stdout>", text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
