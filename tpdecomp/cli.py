from __future__ import annotations

import argparse
import colorsys
import os
import re
import sys
import time
from pathlib import Path

from .detect import detect
from .extract_signatures_from_tpus import extract_signatures
from .ledger import doc_only_name, link_ledger
from .project import reconstruct_bundle
from .reconstruct import code_ratio, reconstruct
from .tpu import load_system_symbols


#: Hue step between consecutive terse-mode progress dots, in degrees.
_DOT_HUE_STEP = 30
#: Fixed hue indexes into the same wheel: step cyan, number
#: yellow. The brand runs the full rainbow instead.
_STEP_HUE_INDEX = 6
_NUMBER_HUE_INDEX = 2

#: ANSI reset / bright white / dim gray (the achromatic specials;
#: hues go through _hue_esc).
_RESET = "\x1b[0m"
_WHITE = "\x1b[97m"
_DIM = "\x1b[90m"


def _hue_esc_full(hue: float) -> str:
    """Truecolor foreground escape for a hue in degrees."""
    red, green, blue = colorsys.hls_to_rgb((hue % 360) / 360, 0.5, 1.0)
    return (f"\x1b[38;2;{round(red * 255)};{round(green * 255)};"
            f"{round(blue * 255)}m")


def _hue_esc(index: int) -> str:
    """Truecolor foreground escape for a hue-wheel index (30 degrees each)."""
    return _hue_esc_full(index * _DOT_HUE_STEP)


def _hue_dot(index: int) -> str:
    """One progress dot, hue-shifted per call, pure function of `index`.

    Hue starts at red and advances 30 degrees per dot, wrapping
    mod 360 (twelve distinct hues per cycle); full saturation at
    half lightness. Reset right after the dot so following output
    keeps the default color.
    """
    return f"{_hue_esc(index)}.{_RESET}"


def _hue_text(text: str, index: int) -> str:
    """`text` painted at a hue-wheel index, reset after."""
    return f"{_hue_esc(index)}{text}{_RESET}"


def _rainbow_text(text: str) -> str:
    """`text` spread across the full hue wheel, per character."""
    return "".join(
        f"{_hue_esc_full((pos * 360 / len(text)) % 360)}{char}{_RESET}"
        for pos, char in enumerate(text))


def _white(text: str) -> str:
    """`text` in bright white, reset after."""
    return f"{_WHITE}{text}{_RESET}"


def _dim(text: str) -> str:
    """`text` dimmed gray, reset after."""
    return f"{_DIM}{text}{_RESET}"


_NUMBER = re.compile(r"(?<![\w.])\d+(?:\.\d+)?(?![\w.])")


def _color_verbose(line: str) -> str:
    """Paint a verbose phase line: gray `[time]`, cyan step, yellow numbers.

    Unconditional - the caller gates on _color_enabled. Numbers
    match as standalone decimals only, so hex words and dotted
    names never fragment.
    """
    match = re.match(r"^(\[.*?\])(\s*)(\S+:)?(.*)$", line)
    if match is None:
        return line
    stamp, gap, step, rest = match.groups()
    out = _dim(stamp) + gap
    if step:
        out += _hue_text(step, _STEP_HUE_INDEX)
    out += _NUMBER.sub(
        lambda m: f"{_hue_esc(_NUMBER_HUE_INDEX)}{m.group(0)}{_RESET}",
        rest)
    return out


def _color_enabled() -> bool:
    """Whether stderr output may carry ANSI color.

    Only a live terminal gets escape codes (piped stderr stays
    plain), never under NO_COLOR, never on a dumb terminal.
    """
    return sys.stderr.isatty() and os.environ.get("NO_COLOR") is None \
        and os.environ.get("TERM") != "dumb"


def _report_ratio(filename: str, contents: str,
                   has_object: bool = False, color: bool = False) -> None:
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
        name = doc_only_name(contents)
        if name == "System":
            marker = " [binary object, System unit equivalent]"
        elif name is not None:
            marker = f" [binary object, stdlib {name} equivalent]"
    if color:
        yellow = _hue_esc(_NUMBER_HUE_INDEX)
        line = (f"  {_white(filename)}: {yellow}{pascal}{_RESET} pascal, "
                f"{yellow}{asm}{_RESET} asm ({yellow}{share:.1f}{_RESET}% "
                f"pas){marker}")
    else:
        line = (f"  {filename}: {pascal} pascal, {asm} asm "
                f"({share:.1f}% pas){marker}")
    print(line, file=sys.stderr)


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
    ap.add_argument("--no-ledger", action="store_true",
                    help="skip the link-and-compare ledger after --project-dir")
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
    color = _color_enabled()
    white = _white if color else (lambda text: text)

    def yellow(value):
        return _hue_text(str(value), _NUMBER_HUE_INDEX) if color else value

    name = os.path.basename(a.input)
    # Compact single-line banner on stderr (stdout stays PAS):
    # the imports plus analyse run silent for a second otherwise.
    brand = _rainbow_text("tpdecomp") if color else "tpdecomp"
    print(f"{brand}: {white(name)}", file=sys.stderr)
    if a.verbose:
        def log(message):
            line = f"[{time.monotonic() - start:6.1f}s] {message}"
            print(_color_verbose(line) if color else line, file=sys.stderr)

        def done(message):
            print(f"\n{message}", file=sys.stderr)
    else:
        count = [0]

        def log(message):
            print(_hue_dot(count[0]) if color else ".", end="",
                  flush=True, file=sys.stderr)
            count[0] += 1

        def done(message):
            print(f"\n{message}", file=sys.stderr)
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
            elapsed = f"{time.monotonic() - start:.1f}"
            done(f"{white(name)}: {yellow(len(files))} bundle files in "
                 f"{white(directory)} in {yellow(elapsed)}s")
            for filename in sorted(files):
                if filename.endswith(".PAS"):
                    _report_ratio(filename, files[filename],
                                  has_object=filename[:-4] + ".OBJ" in files,
                                  color=color)
            if not a.no_ledger:
                log("ledger: linking bundle")
                for line in link_ledger(data, files)[0]:
                    print(line, file=sys.stderr)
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
        elapsed = f"{time.monotonic() - start:.1f}"
        done(f"{white(name)}: {yellow(len(text.splitlines()))} PAS lines in "
             f"{white(a.output)} in {yellow(elapsed)}s")
        _report_ratio(a.output, text, color=color)
    else:
        sys.stdout.buffer.write(text.encode("latin1"))
        elapsed = f"{time.monotonic() - start:.1f}"
        done(f"{white(name)}: {yellow(len(text.splitlines()))} PAS lines on "
             f"stdout in {yellow(elapsed)}s")
        _report_ratio("<stdout>", text, color=color)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
