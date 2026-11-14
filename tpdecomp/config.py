"""Decompiler configuration file and its process-wide application.

The decompilation is an inverted many-to-one problem: many
equivalent sources compile to the same bytes, so every output
decision is a policy rather than a correctness matter. Those
policies live in an INI file instead of the command line, so the
set can grow without cluttering the CLI surface:

* the default file is `tpdecomp.ini` beside the package,
* `--config PATH` replaces it for one run,
* keys absent from the file fall back to the built-in defaults
  below, so a checkout without the file behaves identically.

Values are pushed through the existing process-wide setters
(`reconstruct.set_comments` and friends, `ledger.set_toolchains`),
so library callers keep controlling the same state directly.

INI (via `configparser`) rather than TOML: the package supports
Python 3.9, where `tomllib` does not exist, and the file's shape -
a handful of sections and boolean flags - needs no more.
"""
from __future__ import annotations

import configparser
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple, Union

from .data_layout import set_unused_byte_type
from .ledger import DEFAULT_TOOLCHAINS, set_toolchains
from .reconstruct import (set_comments, set_conservative_bytes,
                          set_drop_padding, set_elide_begin_end,
                          set_scalar_bytes, set_solve_checksums)

#: Repository root (`de.py`'s directory); the default config sits
#: beside the package, mirroring how dosbox.py finds `tools/`.
ROOT = Path(__file__).resolve().parent.parent

#: Default configuration file. A checkout without it runs on the
#: built-in defaults of `Config`.
DEFAULT_CONFIG_PATH = ROOT / "tpdecomp.ini"

#: Toolchains `[compiler] toolchains` may name (see
#: `dosbox.compiler_dir` for where their compilers are found).
KNOWN_TOOLCHAINS = ("7.01", "7.0", "5.5")

#: Sections and `[output]` keys the file may carry; anything else
#: is a typo and an error, not a silently ignored line.
_SECTIONS = ("output", "compiler")
_OUTPUT_KEYS = ("comments", "system_names", "scalar_bytes",
                "conservative_bytes", "unused_byte_type",
                "drop_padding", "elide_begin_end", "solve_checksums")

#: `[output] unused_byte_type` choices: `shortint` selects
#: ShortInt (the default), `byte` selects Byte.
_UNUSED_BYTE_CHOICES = ("shortint", "byte")

#: `[output] elide_begin_end` choices: `none` keeps the
#: begin-end block, `next-line` moves a lone statement onto its
#: own line without the block, `same-line` joins it onto the
#: header when the line still fits.
_ELIDE_CHOICES = ("none", "next-line", "same-line")


@dataclass(frozen=True)
class Config:
    """One complete set of output decisions and compiler settings.

    The field defaults are the built-in defaults: the shipped
    `tpdecomp.ini` spells them out (a test pins the agreement),
    and a load with no file yields exactly these.

    `comments` keeps or drops the `{ ... }` notes (they never
    carry bytes, see `code_ratio`); `system_names` names TP 7.0
    System calls from the bundled symbols; `scalar_bytes`
    declares small byte runs as per-cell scalars instead of
    arrays (both spellings compile byte-identically);
    `conservative_bytes` forces every byte cell to the Byte kind
    instead of the evidence kinds; `unused_byte_type` spells a
    one-byte unreferenced filler: `shortint` selects ShortInt
    (the default), `byte` selects Byte; `drop_padding`
    removes filler fields that are only TPC alignment padding
    when every emitted PAS file is asm-free
    (the compiler regenerates the pad; the caller's byte-perfect
    link is the verification gate); `elide_begin_end` picks the
    single-statement body layout: `none` keeps the begin-end
    block, `next-line` drops it and keeps the statement on its
    own line, `same-line` (the default) joins it onto the header
    when the line still fits (no bytes change either way);
    `solve_checksums` runs the universal length solver on TPU
    inputs so rebuilds come out byte-identical instead of
    carrying the 2-byte checksum gap (needs DOSBox plus the
    pinned toolchain; budget overruns fall back to plain);
    `toolchains` lists the compilers the bundle ledger tries,
    best first.
    """

    comments: bool = True
    system_names: bool = True
    scalar_bytes: bool = True
    conservative_bytes: bool = False
    unused_byte_type: str = "shortint"
    drop_padding: bool = True
    elide_begin_end: str = "same-line"
    solve_checksums: bool = False
    toolchains: Tuple[str, ...] = DEFAULT_TOOLCHAINS


def _flag(source: Path, parser: configparser.ConfigParser,
          key: str) -> bool:
    """One `[output]` boolean, with the file named on a bad value."""
    try:
        return parser.getboolean("output", key)
    except ValueError as err:
        raise ValueError(
            f"config {source}: [output] {key} must be a boolean "
            f"(yes/no)") from err


def _parse(source: Path,
           parser: configparser.ConfigParser) -> Dict[str, object]:
    """Validated keyword values from a parsed file, typos rejected."""
    for section in parser.sections():
        if section not in _SECTIONS:
            raise ValueError(f"config {source}: unknown section "
                             f"[{section}]")
    values: Dict[str, object] = {}
    if "output" in parser:
        for key in parser["output"]:
            if key not in _OUTPUT_KEYS:
                raise ValueError(f"config {source}: unknown key "
                                 f"[output] {key}")
            if key == "elide_begin_end":
                choice = parser["output"][key].strip().lower()
                if choice not in _ELIDE_CHOICES:
                    raise ValueError(
                        f"config {source}: [output] elide_begin_end "
                        f"must be one of "
                        f"{', '.join(_ELIDE_CHOICES)}")
                values[key] = choice
            elif key == "unused_byte_type":
                choice = parser["output"][key].strip().lower()
                if choice not in _UNUSED_BYTE_CHOICES:
                    raise ValueError(
                        f"config {source}: [output] unused_byte_type "
                        f"must be one of shortint (ShortInt), "
                        f"byte (Byte)")
                values[key] = choice
            else:
                values[key] = _flag(source, parser, key)
    if "compiler" in parser:
        for key in parser["compiler"]:
            if key != "toolchains":
                raise ValueError(f"config {source}: unknown key "
                                 f"[compiler] {key}")
        raw = parser["compiler"]["toolchains"]
        items = tuple(part.strip() for part in raw.split(",")
                      if part.strip())
        if not items:
            raise ValueError(f"config {source}: [compiler] toolchains "
                             f"is empty")
        for item in items:
            if item not in KNOWN_TOOLCHAINS:
                raise ValueError(
                    f"config {source}: unknown toolchain {item!r} "
                    f"(known: {', '.join(KNOWN_TOOLCHAINS)})")
        values["toolchains"] = items
    return values


def load_config(path: Optional[Union[str, Path]] = None) -> Config:
    """The configuration to run with: `path`, else the default file.

    `path` (the `--config` override) must exist; the default file
    may be absent, in which case the built-in defaults apply. A
    present file must parse and validate: unknown sections or
    keys, non-boolean flags, and unknown or empty toolchain lists
    raise ValueError naming the file.
    """
    source: Optional[Path] = None
    if path is not None:
        source = Path(path)
        if not source.is_file():
            raise ValueError(f"config not found: {source}")
    elif DEFAULT_CONFIG_PATH.is_file():
        source = DEFAULT_CONFIG_PATH
    if source is None:
        return Config()
    parser = configparser.ConfigParser()
    try:
        with open(source, encoding="utf-8") as stream:
            parser.read_file(stream)
    except OSError as err:
        raise ValueError(f"config {source}: {err}") from err
    except configparser.Error as err:
        raise ValueError(f"config {source}: {err}") from err
    return Config(**_parse(source, parser))


def apply_config(cfg: Config) -> None:
    """Install a loaded configuration process-wide.

    Runs at CLI startup only; library and test callers keep using
    the setters (and `Config()`) directly.
    """
    set_comments(cfg.comments)
    set_conservative_bytes(cfg.conservative_bytes)
    set_scalar_bytes(cfg.scalar_bytes)
    set_unused_byte_type(cfg.unused_byte_type)
    set_drop_padding(cfg.drop_padding)
    set_elide_begin_end(cfg.elide_begin_end)
    set_solve_checksums(cfg.solve_checksums)
    set_toolchains(cfg.toolchains)
