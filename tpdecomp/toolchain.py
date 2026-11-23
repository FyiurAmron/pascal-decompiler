"""Pinned toolchain identities (SHA-256 of extracted compiler files).

The DOS toolchains live outside git (tools/tp70/, tools/tp55/,
tools/tp701/); tools/*.sha256 record the expected bytes of the
vendored ones, and the extractor scripts verify them. The
decompiler re-checks on use: a recorded path whose bytes
differ fails loudly instead of silently misattributing
reconstructed output. Paths never recorded (custom
TP70_DIR/TP55_DIR setups, unvendored toolchains) skip the
check - absence of a pin is not evidence of tampering.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Dict, Optional

from ._accel import _enabled, _rust


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def expected_hashes() -> Dict[str, str]:
    if _enabled():
        return dict(_rust.expected_hashes())
    return _expected_hashes_py()


def _expected_hashes_py() -> Dict[str, str]:
    """Repo-relative path -> SHA-256 hex, from tools/*.sha256."""
    expected: Dict[str, str] = {}
    tools = repo_root() / "tools"
    try:
        records = sorted(tools.glob("*.sha256"))
    except OSError:
        return expected
    for record in records:
        try:
            text = record.read_text(encoding="ascii")
        except (OSError, UnicodeDecodeError):
            continue
        for line in text.splitlines():
            parts = line.split()
            if len(parts) != 2 or len(parts[0]) != 64:
                continue
            try:
                int(parts[0], 16)
            except ValueError:
                continue
            expected[parts[1]] = parts[0].lower()
    return expected


def file_sha(path: Path) -> str:
    if _enabled():
        return _rust.file_sha(path)
    return _file_sha_py(path)


def _file_sha_py(path: Path) -> str:
    """SHA-256 hex of a file's bytes."""
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_file(path: Path, expected: Dict[str, str]) -> Optional[bool]:
    if _enabled():
        return _rust.verify_file(path, expected)
    return _verify_file_py(path, expected)


def _verify_file_py(path: Path, expected: Dict[str, str]) -> Optional[bool]:
    """True when path matches its recorded SHA, False on mismatch,
    None when path is not recorded."""
    try:
        key = str(Path(path).resolve().relative_to(repo_root()))
    except (OSError, ValueError):
        key = str(path)
    want = expected.get(key, expected.get(str(path)))
    if want is None:
        return None
    try:
        return _file_sha_py(Path(path)) == want
    except OSError:
        return False


def check_recorded(path: Path) -> None:
    """Raise ValueError when a recorded toolchain file mismatches.

    Stays Python: it only composes the routed pieces above, so
    monkeypatched tables keep working in every mode.
    """
    if verify_file(path, expected_hashes()) is False:
        raise ValueError(
            f"toolchain file {path} does not match its recorded SHA "
            f"(re-run the extractor in tools/ or update tools/*.sha256)")
