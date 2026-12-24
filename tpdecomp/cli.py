from __future__ import annotations

import argparse
import colorsys
import hashlib
import os
import re
import sys
import time
from typing import Dict, Optional, Tuple
from pathlib import Path

from ._accel import _enabled, _rust
from .config import apply_config, load_config
from .detect import detect
from .extract_signatures_from_tpus import extract_signatures
from .ledger import (doc_only_name, link_ledger_with_image, stdlib_shim,
                     tpu_symbols_source, unit_stock_marker)
from .project import (build_verified_bundle, main_program_file,
                      reconstruct_bundle)
from .reconstruct import code_ratio, reconstruct
from .tpu import (_sibling_tpus, is_system_unit, load_system_symbols,
                  parse_tpu, unit_objects, verify_unit_rebuild)


#: Hue step between consecutive terse-mode progress dots, in degrees.
_DOT_HUE_STEP = 30
#: Fixed hue indexes into the same wheel: step cyan, number
#: yellow, clean-rebuild green, blocked-unit red. The brand
#: runs the full rainbow instead.
_STEP_HUE_INDEX = 6
_NUMBER_HUE_INDEX = 2
_CLEAN_HUE_INDEX = 4
_BLOCKED_HUE_INDEX = 0
#: Provided-TPU rows paint whole-row cyan (the step hue).
_TPU_HUE_INDEX = 6

#: ANSI reset / bright white / dim gray (the achromatic specials;
#: hues go through _hue_esc).
_RESET = "\x1b[0m"
_WHITE = "\x1b[97m"
_DIM = "\x1b[90m"


def _hue_esc_full(hue: float) -> str:
    if _enabled():
        return _rust.hue_esc_full(hue)
    return _hue_esc_full_py(hue)


def _hue_esc_full_py(hue: float) -> str:
    """Truecolor foreground escape for a hue in degrees."""
    red, green, blue = colorsys.hls_to_rgb((hue % 360) / 360, 0.5, 1.0)
    return (f"\x1b[38;2;{round(red * 255)};{round(green * 255)};"
            f"{round(blue * 255)}m")


def _hue_esc(index: int) -> str:
    if _enabled():
        return _rust.hue_esc(index)
    return _hue_esc_py(index)


def _hue_esc_py(index: int) -> str:
    """Truecolor foreground escape for a hue-wheel index (30 degrees each)."""
    return _hue_esc_full(index * _DOT_HUE_STEP)


def _hue_dot(index: int) -> str:
    if _enabled():
        return _rust.hue_dot(index)
    return _hue_dot_py(index)


def _hue_dot_py(index: int) -> str:
    """One progress dot, hue-shifted per call, pure function of `index`.

    Hue starts at red and advances 30 degrees per dot, wrapping
    mod 360 (twelve distinct hues per cycle); full saturation at
    half lightness. Reset right after the dot so following output
    keeps the default color.
    """
    return f"{_hue_esc(index)}.{_RESET}"


def _hue_text(text: str, index: int) -> str:
    if _enabled():
        return _rust.hue_text(text, index)
    return _hue_text_py(text, index)


def _hue_text_py(text: str, index: int) -> str:
    """`text` painted at a hue-wheel index, reset after."""
    return f"{_hue_esc(index)}{text}{_RESET}"


def _rainbow_text(text: str) -> str:
    if _enabled():
        return _rust.rainbow_text(text)
    return _rainbow_text_py(text)


def _rainbow_text_py(text: str) -> str:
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


def _paint_subject(subject: str) -> str:
    if _enabled():
        return _rust.paint_subject(subject)
    return _paint_subject_py(subject)


def _paint_subject_py(subject: str) -> str:
    """`subject:` in step cyan, the whole subject (spaces included)."""
    return _hue_text(subject, _STEP_HUE_INDEX)


def _color_verbose(line: str) -> str:
    if _enabled():
        return _rust.color_verbose(line)
    return _color_verbose_py(line)


def _color_verbose_py(line: str) -> str:
    """Paint a verbose phase line: gray `[time]`, cyan subject, yellow numbers.

    Unconditional - the caller gates on _color_enabled. The
    subject is everything up to the first colon, so multi-word
    subjects paint whole; the indent before it (none for a group
    lead, two spaces for a detail) stays verbatim. Numbers
    match as standalone decimals only, so hex words and dotted
    names never fragment.
    """
    match = re.match(r"^(\[[^\]]*\])(.*)$", line)
    if match is None:
        return line
    stamp, rest = match.groups()
    message = rest.lstrip(" ")
    indent = rest[:len(rest) - len(message)]
    subject, colon, detail = message.partition(":")
    out = _dim(stamp) + indent
    if colon:
        out += _paint_subject(subject + ":")
    else:
        detail = subject
    out += _NUMBER.sub(
        lambda m: f"{_hue_esc(_NUMBER_HUE_INDEX)}{m.group(0)}{_RESET}",
        detail)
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
        marker = " [PAS+OBJ]"
        name = doc_only_name(contents)
        if name == "System":
            marker = " [PAS+OBJ == System equiv]"
        elif name is not None:
            marker = f" [PAS+OBJ == {name} equiv]"
    if color:
        yellow = _hue_esc(_NUMBER_HUE_INDEX)
        line = (f"  {_white(filename)}: {yellow}{pascal}{_RESET} pascal, "
                f"{yellow}{asm}{_RESET} asm ({yellow}{share:.1f}{_RESET}% "
                f"pas){marker}")
    else:
        line = (f"  {filename}: {pascal} pascal, {asm} asm "
                f"({share:.1f}% pas){marker}")
    print(line, file=sys.stderr)


def _bundle_table(files, rows, color: bool = False,
                  census: Optional[Dict[str, Tuple[int, int,
                                                   Optional[str]]]] = None
                  ) -> None:
    """One combined per-file table: decompiled lines plus linked sizes.

    Printed only once the link behind it is done, so ratios and
    ledger rows always describe the same bundle. Rows list in
    linked-paragraph order (actual layout); rows without a
    linked paragraph trail alphabetically. Columns align
    on dynamic widths (numbers right, filenames left); numbers
    yellow exactly like _report_ratio. The filename grades its
    row: red while the size, diffs, or relocs cell itself is
    red; green only at a 100.0 Pascal share; yellow otherwise.
    A PAS+OBJ wrapper converted nothing: a linked one reads
    0 / 0 / 0.0, the worst share, and a documentary one (never
    linked) dashes its Pascal cells.
    The size column merges orig/linked sizes as `orig / linked`
    with a single space around the slash and each side
    space-padded from the left, so the slashes align
    top-to-bottom. Minted unit TPUs list with dashed Pascal shares (binary,
    not source); TPU-shadowed underscore wrappers stay audit
    files and are skipped like .OBJ files. The spans column
    reports bare `converted / total` located spans per unit,
    padded and spaced like the size column, in red while a
    blocking gate parks it; files without span data
    (programs, stubs, data units) show a dash. The `%pas` cell
    reads red for any share below 100.0 (green at 100.0 for a
    decoded file); a demoted row stays white. The `pas` and
    `asm` cells read green together at a native 100.0 that
    is neither PAS+OBJ nor TPU (really fully reconstructed).
    A demoted stdlib stub and the implicit System row paint
    entirely white (cells and marker): neither carries a
    grading claim. The System shim's reloc cell inverts the
    usual rule - green at x/0, red at x/non-zero - and the
    implicit System's link-only row carries no reloc tally at
    all. Linked TPU files and duplicated TPU-unit segments
    paint entirely cyan.
    """
    from .ledger import tpu_shadowed
    names = sorted(fn for fn in files
                   if (fn.endswith(".PAS") and not tpu_shadowed(fn, files))
                   or (fn.endswith(".TPU") and not fn.startswith("_")
                       and isinstance(files[fn], bytes)))
    by_row = {row.filename: row for row in rows or []}
    extra = [row for row in rows or [] if row.filename not in files]
    census = census or {}

    def _para_key(filename: str):
        row = by_row.get(filename)
        para = row.linked_para if row is not None else None
        return (para is None, para or 0, filename)

    order = sorted(names + [row.filename for row in extra],
                   key=_para_key)
    orig_w = 0
    linked_w = 0
    reloc_o_w = 0
    reloc_n_w = 0
    spans_c_w = 0
    spans_t_w = 0
    for filename in order:
        row = by_row.get(filename)
        if row is not None:
            orig_w = max(orig_w, len(_cell(row.orig_size)))
            linked_w = max(linked_w, len(_cell(row.linked_size)))
            reloc_o_w = max(reloc_o_w, len(_cell(row.orig_relocs)))
            reloc_n_w = max(reloc_n_w, len(_cell(row.new_relocs)))
        hit = (census or {}).get(filename)
        if hit is None and filename.endswith(".TPU"):
            hit = (census or {}).get(filename[:-4] + ".PAS")
        if hit is not None:
            spans_c_w = max(spans_c_w, len(str(hit[0])))
            spans_t_w = max(spans_t_w, len(str(hit[1])))
    body = []
    for filename in order:
        row = by_row.get(filename)
        if filename in files and isinstance(files[filename], str):
            pascal, asm = code_ratio(files[filename])
        else:
            pascal, asm = None, None
        if row is None:
            ledger = ["-", "-", "-", "-"]
        else:
            # Each side space-padded from the left so the
            # slashes align top-to-bottom down the column.
            if row.orig_relocs is None and row.new_relocs is None:
                reloc_cell = f"{'-':>{reloc_o_w + 3 + reloc_n_w}}"
            else:
                reloc_cell = (
                    f"{_cell(row.orig_relocs):>{reloc_o_w}} / "
                    f"{_cell(row.new_relocs):>{reloc_n_w}}")
            ledger = [
                f"{_cell(row.orig_size):>{orig_w}} / "
                f"{_cell(row.linked_size):>{linked_w}}",
                f"{row.linked_para:04X}" if row.linked_para is not None
                else "-",
                _cell(row.content_diffs),
                reloc_cell,
            ]
        hit = census.get(filename)
        if hit is None and filename.endswith(".TPU"):
            # Census keys are PAS names; a minted TPU carries
            # its wrapper's census.
            hit = census.get(filename[:-4] + ".PAS")
        if hit is None:
            spans = "-"
        else:
            converted, total, _ = hit
            spans = (f"{converted:>{spans_c_w}} / "
                     f"{total:>{spans_t_w}}")
        marker = _object_marker(files, filename)
        if pascal is not None and marker.startswith("[PAS+OBJ"):
            # A wrapper only declares its OBJ: a linked one lifted
            # nothing, a documentary one adds no code to the link.
            pascal, asm = (None, None) \
                if doc_only_name(files[filename]) is not None else (0, 0)
        if pascal is None:
            cells = [filename, "-", "-", "-"] + ledger + [spans]
        else:
            total = pascal + asm
            share = 100.0 * pascal / total if total else 0.0
            cells = [filename, str(pascal), str(asm), f"{share:.1f}"] \
                + ledger + [spans]
        body.append((cells, marker))
    header = ["file", "pas", "asm", "%pas", "size orig/link", "para",
              "diffs", "relocs", "spans"]
    blocked = {fn for fn, hit in (census or {}).items()
               if hit[2] is not None}
    size_i, diffs_i, relocs_i, spans_i = (header.index(name) for name in
                                         ("size orig/link", "diffs", "relocs",
                                          "spans"))
    widths = [len(cell) for cell in header]
    for cells, _ in body:
        for pos, cell in enumerate(cells):
            widths[pos] = max(widths[pos], len(cell))
    lines = ["  " + "  ".join(
        cell.ljust(widths[pos]) if pos == 0 else cell.rjust(widths[pos])
        for pos, cell in enumerate(header))]
    for cells, marker in body:
        filename = cells[0].strip()
        if color and _white_row(files, by_row.get(filename), filename):
            # No grading claim: paint every cell (and the marker)
            # white, overriding the shim/reloc rules below.
            painted = [_white(cell.ljust(widths[pos]) if pos == 0
                              else cell.rjust(widths[pos]))
                       for pos, cell in enumerate(cells)]
            line = "  " + "  ".join(painted)
            if marker:
                line += "  " + _white(marker)
            lines.append(line)
            continue
        if color and _cyan_row(filename):
            painted = [_hue_text(cell.ljust(widths[pos]) if pos == 0
                                 else cell.rjust(widths[pos]), _TPU_HUE_INDEX)
                       for pos, cell in enumerate(cells)]
            line = "  " + "  ".join(painted)
            if marker:
                line += "  " + _hue_text(marker, _TPU_HUE_INDEX)
            lines.append(line)
            continue
        painted = []
        for pos, cell in enumerate(cells):
            padded = cell.ljust(widths[pos]) if pos == 0 \
                else cell.rjust(widths[pos])
            if pos == 0:
                if color:
                    name = cell.strip()
                    row = by_row.get(name)
                    shim = _shim_at(files, name)
                    system_shim = shim is not None \
                        and shim[0] == "System"
                    if _size_is_red(row) or _diffs_is_red(row) \
                            or _relocs_is_red(row, system_shim):
                        painted.append(_hue_text(padded,
                                                 _BLOCKED_HUE_INDEX))
                    elif cells[3] == "100.0" \
                            and not marker.startswith("[PAS+OBJ"):
                        painted.append(_hue_text(padded,
                                                 _CLEAN_HUE_INDEX))
                    else:
                        painted.append(_hue_text(padded,
                                                 _NUMBER_HUE_INDEX))
                else:
                    painted.append(padded)
                continue
            if not color:
                painted.append(padded)
                continue
            if pos == spans_i:
                if cells[0].strip() in blocked:
                    painted.append(_hue_text(padded, _BLOCKED_HUE_INDEX))
                    continue
                hit = (census or {}).get(cells[0].strip())
                if hit is not None and hit[0] == hit[1]:
                    painted.append(_hue_text(padded, _CLEAN_HUE_INDEX))
                    continue
            elif pos == 3 and cell == "100.0" \
                    and not marker.startswith("[PAS+OBJ"):
                painted.append(_hue_text(padded, _CLEAN_HUE_INDEX))
                continue
            elif pos == 3 and cell not in ("100.0", "-"):
                # Any partial Pascal emission reads red.
                painted.append(_hue_text(padded, _BLOCKED_HUE_INDEX))
                continue
            elif pos in (1, 2) and cells[2] == "0" \
                    and cells[3] == "100.0" \
                    and not marker.startswith("[PAS+OBJ") \
                    and not cells[0].strip().endswith(".TPU"):
                # Really fully reconstructed: zero asm left in
                # native source (a PAS+OBJ wrapper or TPU row
                # never reads done).
                painted.append(_hue_text(padded, _CLEAN_HUE_INDEX))
                continue
            else:
                row = by_row.get(cells[0].strip())
                if row is not None and pos == size_i \
                        and row.orig_size is not None \
                        and row.orig_size == row.linked_size:
                    painted.append(_hue_text(padded, _CLEAN_HUE_INDEX))
                    continue
                if row is not None and pos == size_i \
                        and _size_is_red(row):
                    painted.append(_hue_text(padded, _BLOCKED_HUE_INDEX))
                    continue
                if row is not None and pos == diffs_i:
                    if row.content_diffs == 0:
                        painted.append(
                            _hue_text(padded, _CLEAN_HUE_INDEX))
                        continue
                    if _diffs_is_red(row):
                        painted.append(
                            _hue_text(padded, _BLOCKED_HUE_INDEX))
                        continue
                if row is not None and pos == relocs_i:
                    shim = _shim_at(files, cells[0].strip())
                    system_shim = shim is not None \
                        and shim[0] == "System"
                    if system_shim:
                        # Inverted for the System shim: green at
                        # x/0 (the stub stays out of the link),
                        # red while the link still pulls it in.
                        painted.append(_hue_text(
                            padded, _CLEAN_HUE_INDEX
                            if row.new_relocs == 0
                            else _BLOCKED_HUE_INDEX))
                        continue
                    if row.orig_relocs is None \
                            and row.new_relocs is None:
                        # Link-only segment: no original side to
                        # compare, so the tally stays neutral.
                        pass
                    elif row.orig_relocs == row.new_relocs:
                        painted.append(_hue_text(padded,
                                                 _CLEAN_HUE_INDEX))
                        continue
                    elif _relocs_is_red(row):
                        painted.append(_hue_text(padded,
                                                 _BLOCKED_HUE_INDEX))
                        continue
            painted.append(_hue_text(padded, _NUMBER_HUE_INDEX))
        line = "  " + "  ".join(painted)
        if marker:
            line += "  " + marker
        lines.append(line)
    for line in lines:
        print(line, file=sys.stderr)


def _cell(value) -> str:
    """A ledger number cell, dashed when the link has no value."""
    return str(value) if value is not None else "-"


def _shim_at(files, filename: str) -> Optional[Tuple[str, bool]]:
    """Standard-library shim behind a bundle file, else None.

    Returns (library, demoted); see ledger.stdlib_shim.
    """
    text = files.get(filename)
    return stdlib_shim(text) if isinstance(text, str) else None


def _white_row(files, row, filename: str) -> bool:
    """Rows with no grading claim: demoted stubs and implicit System.

    A demoted stdlib stub never links, and the implicit System
    row has no original side; neither can be graded, so both
    paint entirely white instead of carrying green/red cells
    (see _bundle_table).
    """
    shim = _shim_at(files, filename)
    if shim is not None and shim[1]:
        return True
    return (row is not None and row.orig_size is None
            and filename.lower() == "system")


def _cyan_row(filename: str) -> bool:
    """TPU rows paint whole-row cyan (linked binary units)."""
    return filename.endswith(".TPU")


def _size_is_red(row) -> bool:
    """Size cell paints red: orig known and links different."""
    return (row is not None and row.orig_size is not None
            and row.orig_size != row.linked_size)


def _diffs_is_red(row) -> bool:
    """Diffs cell paints red: a known nonzero count."""
    return (row is not None and row.content_diffs is not None
            and row.content_diffs != 0)


def _relocs_is_red(row, system_shim: bool = False) -> bool:
    """Relocs cell paints red: tally dropped (System inverted).

    The System shim inverts the usual rule (green at x/0,
    red while the link still pulls it in); a row with no
    tally on either side stays neutral.
    """
    if row is None:
        return False
    if system_shim:
        return row.new_relocs != 0
    if row.orig_relocs is None and row.new_relocs is None:
        return False
    return row.orig_relocs != row.new_relocs


def _report_byte_perfect(original: bytes, rebuilt: bytes,
                         directory: Optional[Path], color: bool,
                         kind: str = "EXE") -> None:
    """Announce an exact rebuild and record both digests.

    Called only when the rebuilt image equals the input byte
    for byte. The screen gets one green line; the digests land
    in `byte-perfect.txt` under the given directory (None for
    stdout runs, which keep the screen line only), one per
    line, with no ANSI codes. A run that is not byte-perfect
    removes the stale file, so the artifact always describes
    the latest build.
    """
    orig_sha = hashlib.sha256(original).hexdigest()
    new_sha = hashlib.sha256(rebuilt).hexdigest()
    head = "Decompiled byte-perfect."
    if color:
        head = _hue_text(head, _CLEAN_HUE_INDEX)
    print(head, file=sys.stderr)
    if directory is not None:
        (directory / "byte-perfect.txt").write_text(
            f"SHA256 {kind} source: {orig_sha}\n"
            f"SHA256 {kind} decomp: {new_sha}\n",
            encoding="ascii")


def _object_marker(files, filename: str) -> str:
    """The binary-object note for a bundle file, else empty.

    Demoted stubs name their stock equivalent exactly;
    linked stubs grade stock resemblance (`!!` identified
    but pinned, `??` partial - see ledger.unit_stock_marker).
    Minted unit TPUs grade their recorded patch instead
    (`[TPU == Base.N patch]` from the side-artifact tag).
    Units named from a provided TPU note `[symbol names
    from TPU]`.
    """
    from .ledger import (patch_tag_name, system_layout_marker, system_link_text,
                         tpu_side_text)
    if filename.endswith(".TPU") and isinstance(files.get(filename), bytes):
        if filename == "SYSTEM.TPU" and system_link_text(files):
            return system_layout_marker(files)
        side = tpu_side_text(files, filename[:-4])
        tag = patch_tag_name(side)
        if tag is not None:
            return f"[TPU == {tag} patch]"
        if "tpdecomp init-entry:" in side:
            return "[TPU: init]"
        return "[TPU]"
    if filename.endswith(".PAS") and filename[:-4] + ".OBJ" in files:
        name = doc_only_name(files[filename])
        if name is not None:
            return f"[PAS+OBJ == {name} equiv]"
        return unit_stock_marker(files[filename])
    text = files.get(filename)
    if filename.endswith(".PAS") and isinstance(text, str) \
            and tpu_symbols_source(text) is not None:
        return "[symbol names from TPU]"
    return ""


def _offer_stock_patches(data: bytes, accept: Optional[bool]) -> float:
    """Record detected stock-unit patches (see scan_stock_windows).

    `accept` True/False forces creation/refusal; None asks
    interactively (refuses without a TTY, so tests and pipes
    never hang). Records land under tools/tpXYZ.patches/ as
    <unit>.tpu.patch.N + <unit>.tpu.N. A scan whose record
    already exists is skipped silently in every mode - an
    identical patch is never asked for twice. Never raises:
    patch recording is auxiliary to the decompilation itself.
    Returns seconds spent waiting on the prompt (callers
    exclude it from elapsed time).
    """
    from .stockunits import (build_patch_record, find_matching_record,
                             scan_stock_windows, stock_patches_dir,
                             stock_tpu_image, write_stock_patch)
    scans = [s for s in scan_stock_windows(data) if s.spans]
    if not scans:
        return 0.0
    waited = 0.0
    for scan in scans:
        total = sum(len(new) for _, _, _, new in scan.spans)
        try:
            stock_tpu, source, sha256, tpu_offset = stock_tpu_image(
                scan.unit, scan.builds[0])
        except ValueError as err:
            print(f"  patch skipped ({scan.unit}: {err})",
                  file=sys.stderr)
            continue
        directory = stock_patches_dir(scan.builds[0])
        try:
            _, text, _ = build_patch_record(
                scan, stock_tpu, source, sha256, tpu_offset)
        except ValueError as err:
            print(f"  patch skipped ({scan.unit}: {err})",
                  file=sys.stderr)
            continue
        if find_matching_record(directory, scan.unit.lower(),
                                text) is not None:
            continue
        question = (f"Stock patch detected: {scan.unit} block "
                    f"{scan.block}, {len(scan.spans)} spans "
                    f"({total} bytes) at {scan.paragraph:04X}h. "
                    f"Create patch entry? [y/N] ")
        if accept is False:
            print(f"  patch available: {scan.unit} block {scan.block} "
                  f"({total} bytes); -y records it", file=sys.stderr)
            continue
        if accept is None:
            if not sys.stdin.isatty():
                print(f"  patch available: {scan.unit} block "
                      f"{scan.block} ({total} bytes); -y records it",
                      file=sys.stderr)
                continue
            print(f"  {question}", end="", file=sys.stderr, flush=True)
            asked = time.monotonic()
            answer = sys.stdin.readline().strip().lower()
            waited += time.monotonic() - asked
            if answer not in ("y", "yes"):
                continue
        try:
            patch_name, tpu_name, _ = write_stock_patch(
                directory, scan, stock_tpu, source, sha256, tpu_offset)
        except ValueError as err:
            print(f"  patch skipped ({scan.unit}: {err})",
                  file=sys.stderr)
            continue
        print(f"  patch recorded: {directory.name}/{patch_name} + "
              f"{tpu_name}", file=sys.stderr)
    return waited


def _main_program_text(data: bytes, path: str, symbols, log,
                       solve_budget_s: float = 3600.0) -> str:
    """The main program's source as the bundle reconstructs it.

    One path: the whole bundle is built (unit models, far-call
    names, the shared renderer) and only its main file is kept.
    Inputs the bundle does not take (TPUs, TP 5.5) have no linked
    units to model and reconstruct on their own.
    """
    art = detect(data)
    if art.kind != "exe" or art.version != "7.0":
        if art.kind == "tpu":
            sibs, skipped = _sibling_tpus(path)
            for fn, reason in skipped:
                print(f"tpdecomp: skipping sibling {fn}: {reason}",
                      file=sys.stderr)
            return reconstruct(data, path, far_names=symbols,
                               progress=log, siblings=sibs,
                               solve_budget_s=solve_budget_s)
        return reconstruct(data, path, far_names=symbols, progress=log)
    files = reconstruct_bundle(data, path, far_names=symbols, progress=log)
    return files[main_program_file(path)]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tpdecomp", description=__doc__)
    ap.add_argument("input", help="EXE or TPU file produced by Turbo Pascal 5.5 / 7.0")
    ap.add_argument("-o", "--output",
                    help="write single-file PAS here (default: stdout; implies --only-main)")
    ap.add_argument("-p", "--project-dir",
                    help="write a multi-file TP 7.0 project bundle here "
                         "(required for EXE input unless --only-main; "
                         "with TPU input it is shorthand for single-file "
                         "DIR/<Unit>.PAS)")
    ap.add_argument("-m", "--only-main", action="store_true",
                    help="reconstruct the whole bundle, then emit only the "
                         "main program's file (no project directory, no "
                         "ledger)")
    ap.add_argument("--config",
                    help="read decompiler settings from this INI file "
                         "instead of tpdecomp.ini")
    ap.add_argument("-d", "--detect", action="store_true",
                    help="only print kind/version")
    ap.add_argument("-e", "--extract-tpl", action="store_true",
                    help="split a TPL library into its unit TPUs under "
                         "--project-dir DIR instead of decompiling")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="log phase timings to stderr (a one-line summary always goes there)")
    ap.add_argument("--force-extract-signatures", action="store_true",
                    help="re-extract library signatures instead of reusing the build cache")
    ap.add_argument("--no-ledger", action="store_true",
                    help="skip the link-and-compare ledger (bundle mode only)")
    ap.add_argument("-y", "--yes", action="store_true",
                    help="record detected stock-unit patches without asking")
    ap.add_argument("-n", "--no", action="store_true",
                    help="refuse detected stock-unit patches without asking")
    ap.add_argument("--no-solve", action="store_true",
                    help="skip the checksum solver for TPU input (emit the "
                         "plain reconstruction instead of byte-perfect)")
    a = ap.parse_args(argv)
    try:
        cfg = load_config(a.config)
    except ValueError as err:
        ap.error(str(err))
    apply_config(cfg)
    data = open(a.input, "rb").read()
    if a.detect:
        art = detect(data)
        print(f"{art.kind} version={art.version} verified={art.verified} ({art.detail})")
        return 0
    if a.extract_tpl:
        if a.output or a.only_main:
            ap.error("--extract-tpl cannot be combined with --output "
                     "or --only-main")
        if not a.project_dir:
            ap.error("--extract-tpl requires --project-dir DIR "
                     "(units go under DIR/)")
        from .stockunits import extract_tpl_units
        try:
            units = extract_tpl_units(data)
        except ValueError as err:
            print(f"tpdecomp: {err}", file=sys.stderr)
            return 2
        directory = Path(a.project_dir)
        directory.mkdir(parents=True, exist_ok=True)
        seen = set()
        for unit_name, offset, blob in units:
            filename = f"{unit_name.upper()}.TPU"
            if filename in seen:
                print(f"tpdecomp: duplicate unit {unit_name} "
                      f"in library", file=sys.stderr)
                return 2
            seen.add(filename)
            (directory / filename).write_bytes(blob)
            detail = f"{len(blob)} bytes"
            if a.verbose:
                from .tpu import parse_tpu
                unit = parse_tpu(blob)
                detail += (f", {len(unit.entries)} entries, "
                           f"{len(unit.blocks)} code blocks")
            print(f"{filename}: offset {offset:#x}, {detail}")
        return 0
    try:
        is_tpu_input = detect(data).kind == "tpu"
    except ValueError:
        is_tpu_input = False
    if is_tpu_input:
        # Byte-perfect TPU output by default (the checksum solver
        # closes the 2-byte gap); --no-solve keeps the plain
        # reconstruction. Gated to 7.0 with a toolchain present -
        # anything else falls back silently to the plain path.
        from . import emu
        from .reconstruct import set_solve_checksums
        from .tpu import parse_tpu
        try:
            gated = parse_tpu(data).version == "7.0"
        except Exception:
            gated = False
        if not a.no_solve and gated \
                and emu.compiler_dir("7.0") is not None \
                and emu.dosbox_cmd() is not None:
            set_solve_checksums(True)
        else:
            set_solve_checksums(False)
            if not a.no_solve and gated:
                print("tpdecomp: solver skipped (no emulator)",
                      file=sys.stderr)
    if a.only_main and a.project_dir and not is_tpu_input:
        ap.error("--only-main and --project-dir cannot be combined")
    if a.yes and a.no:
        ap.error("--yes and --no cannot be combined")
    if a.output and a.project_dir:
        ap.error("--output and --project-dir cannot be combined "
                 "(single-file output goes to --output, the bundle into --project-dir)")
    if a.project_dir and not a.output and is_tpu_input:
        # -p DIR with TPU input is shorthand for single-file output
        # into DIR/<Unit>.PAS (bundle mode only handles EXE, and the
        # filename must match the declared unit for TPC to compile it).
        from .tpu import _ident, parse_tpu
        try:
            unit = parse_tpu(data).name or _ident(a.input)
        except Exception:
            # Filename choice must never fail; a corrupt TPU still
            # reports through the single-file path below.
            unit = _ident(a.input)
        directory = Path(a.project_dir)
        directory.mkdir(parents=True, exist_ok=True)
        a.output = str(directory / f"{unit}.PAS")
        a.project_dir = None
    if a.output and not a.only_main:
        # A file target can only hold single-file output.
        a.only_main = True
    if not a.only_main and not a.project_dir:
        if is_tpu_input:
            # Bundle mode rejects TPUs ("not an MZ executable"),
            # so single-file output is the only sensible default.
            a.only_main = True
        else:
            ap.error("--project-dir is required (the bundle is the default; "
                     "--only-main for single-file output)")
    symbols = load_system_symbols() if cfg.system_names else None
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
            print(f"{message}", file=sys.stderr)
    else:
        count = [0]

        def log(message):
            print(_hue_dot(count[0]) if color else ".", end="",
                  flush=True, file=sys.stderr)
            count[0] += 1

        def done(message):
            print(f"\n{message}", file=sys.stderr)
    try:
        if not a.only_main:
            unit_census: Dict[str, Tuple[int, int, Optional[str]]] = {}
            if a.verbose:
                log("  bundle: scanning for patched units")
            # Prompt waiting never counts toward elapsed time.
            start += _offer_stock_patches(
                data, True if a.yes else False if a.no else None)
            report = None
            if a.no_ledger:
                rows, version, note = None, None, None
                linked_exe = None
                files = reconstruct_bundle(data, a.input, far_names=symbols,
                                           progress=log, census=unit_census,
                                           tpu_dir=os.path.dirname(
                                               os.path.abspath(a.input)))
            else:
                (rows, version, note, files, linked_exe,
                 report) = build_verified_bundle(
                     data, a.input, far_names=symbols,
                     progress=log, census=unit_census,
                     tpu_dir=os.path.dirname(os.path.abspath(a.input)))
                if rows is not None:
                    diffs = sum(row.content_diffs or 0 for row in rows)
                    log(f"  ledger: {len(rows)} files, {diffs} diffs")
                # `files` now carries minted patched TPUs with
                # their wrappers underscored (see
                # project.apply_minted_tpus): the TPU is the
                # linked artifact, the wrapper pure audit.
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
            if rows is not None:
                print(f"  ledger (linked with {version}):",
                      file=sys.stderr)
            elif note is not None:
                print(f"  ledger skipped: {note}", file=sys.stderr)
            if report is not None and (report["rounds"] > 1
                                       or not report["verified"]):
                demoted = ['main' if p < 0 else f'{p:04X}'
                             for p in report["rtl_unsafe"]]
                detail = (f"demoted {demoted}"
                          if report["rtl_unsafe"] else "no demote")
                issues = ("; escalated: " + ", ".join(report["escalated"])
                          if report["escalated"] else "")
                print(f"  verify: {report['rounds']} rounds, {detail}"
                      f"{issues}", file=sys.stderr)
            _bundle_table(files, rows, color, census=unit_census)
            # A stale byte-perfect.txt must not outlive the build it
            # described: the artifact tracks the latest link only.
            record = directory / "byte-perfect.txt"
            if linked_exe is not None and linked_exe == data:
                _report_byte_perfect(data, linked_exe, directory, color)
            elif record.exists():
                record.unlink()
            return 0
        text = _main_program_text(data, a.input, symbols, log,
                                     solve_budget_s=120)
    except (NotImplementedError, ValueError) as e:
        if not a.verbose:
            print(file=sys.stderr)
        print(f"tpdecomp: {e}", file=sys.stderr)
        return 2
    verified = None
    side_objects: Dict[str, bytes] = {}
    if is_tpu_input:
        # Synthesized $L companions (external bodies) stage
        # for the verify below and ship beside -o output.
        side_objects = unit_objects(data)
        # The rebuild judges the text just emitted; reporting
        # waits for the summary below, EXE order (table first,
        # verdict last).
        verified = verify_unit_rebuild(data, a.input, text,
                                       progress=log,
                                       objects=side_objects or None)
    if a.output:
        with open(a.output, "w", encoding="latin1", newline="\n") as stream:
            stream.write(text)
        for obj_name, obj_bytes in side_objects.items():
            with open(Path(a.output).parent / obj_name, "wb") as stream:
                stream.write(obj_bytes)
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
    if verified is not None:
        fresh, version, note = verified
        record = Path(a.output).parent / "byte-perfect.txt" \
            if a.output else None
        if fresh is not None and fresh == data:
            _report_byte_perfect(data, fresh,
                                 record.parent if record else None,
                                 color, kind="TPU")
        else:
            if record is not None and record.exists():
                record.unlink()
            if version is None:
                print(f"  verify skipped: {note}", file=sys.stderr)
            elif is_system_unit(parse_tpu(data).name):
                print(note, file=sys.stderr)
            elif a.verbose:
                if note is not None:
                    log(f"  verify: {note} (TPC {version})")
                else:
                    ndiffs = sum(1 for x, y in zip(fresh, data)
                                 if x != y) + abs(len(fresh) - len(data))
                    log(f"  verify: rebuilt TPU differs in {ndiffs} "
                        f"bytes (TPC {version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
