"""Locate (and extract) the external tools the rte200 battery needs.

The battery works on third-party runtime patches downloaded by
rte200_fetch.py; the archives are not part of the repository.
When an archive is present, the needed members are extracted into
build/tmp/rte200/x/<dir>/ on demand; when it is absent the
consumer probe says so and skips.

`_`-prefixed so the sweep runner does not execute it.
"""
from __future__ import annotations

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "build" / "tmp" / "rte200"


def _member(archive: str, name: str, dest: Path):
    zpath = BASE / archive
    if not zpath.is_file():
        return None
    if dest.is_file():
        return dest
    with zipfile.ZipFile(zpath) as zf:
        match = next((n for n in zf.namelist()
                      if n.upper() == name.upper()), None)
        if match is None:
            return None
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(zf.read(match))
    return dest


def member(archive: str, name: str, rel: str):
    """Extract `name` from `archive` to BASE/rel; None when absent."""
    return _member(archive, name, BASE / rel)


def ctbppat_orig():
    """The CTBPPAT original, extracted (and cached) from ctbppat.zip."""
    dest = BASE / "CTBPPAT_orig.exe"
    if dest.is_file():
        return dest
    got = member("ctbppat.zip", "CTBPPAT.EXE", "x/ctbppat/CTBPPAT.EXE")
    if got is None:
        return None
    dest.write_bytes(got.read_bytes())
    return dest


def skip(what: str) -> None:
    print(f"{what} absent (external rte200 inputs, not archived); "
          f"run probes/py/rte200_fetch.py to fetch them; skipped")
    raise SystemExit(0)
