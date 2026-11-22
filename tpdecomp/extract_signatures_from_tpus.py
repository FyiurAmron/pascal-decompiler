"""Library signature extraction (item 5 rule support).

Parses supplied libraries (TPU/TPL unit images) for procedure
declarations and emits deterministic signature records, so
matchers resolve names, arities, and return types from call
addresses instead of catalogues. A 20-unit app needs no new
code: its units parse the same way.

A 7.x procedure symbol carries its result type tag, its
parameter count, and one 5-byte descriptor per parameter
(type tag, two opaque bytes, value/var kind). Tags are
compiler-assigned type IDs, stable across every bundled 7.x
library (asserted by test_anchor_type_ids_stable) - the same
status as instruction encodings, not a routine catalogue.
Only scalar anchors resolve to names here; structured tags
stay opaque (their routines still match by shape, with arity
from callee cleanup). 5.5 records use another layout: names,
counts, and entries extract, params stay opaque.

Determinism: providers scan in fixed root/file order, units
in file order, records sort by (source, unit, name, build);
provenance is repo-relative paths (no absolute paths, no
timestamps).

Persistence: records cache as JSON under build/ (see
cache_path), with a manifest of provider file hashes. A run
reuses the cache when every manifest hash still matches and
re-extracts otherwise; --force-extract-signatures (de.py)
re-extracts unconditionally. Cache I/O failures fall back to
live extraction, never fail the run.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import stockunits
from .disasm import _has_pfx, disassemble
from .toolchain import repo_root
from .tpu import PROC_ID, Tpu, _hash_objects
from capstone.x86_const import (X86_INS_JMP, X86_INS_RETF)


# Compiler-assigned scalar type IDs (7.x): tag -> Pascal name.
# Stability across all bundled libraries is pinned by
# test_anchor_type_ids_stable; meaning cross-checked once
# against the RTL Crt interface (KeyPressed: Boolean,
# Delay(Ms: Word), TextColor(Color: Byte), ...).
_TYPE_NAMES_70: Dict[int, str] = {
    0x0116: "Byte",
    0x013E: "Word",
    0x012A: "Integer",
    0x0172: "Boolean",
    0x01CE: "Char",
}

BOOLEAN_TAG_70 = 0x0172

# Descriptor kind byte: value parameters arrive on the stack
# (scalars as words), var parameters as 4-byte far pointers.
_VAR_KIND = 0x06


@dataclass(frozen=True)
class Signature:
    """One procedure declaration from a supplied library."""
    unit: str                       # TPU-declared unit name
    name: str                       # procedure name
    entry: int                      # TPU entry index (-1 unknown)
    nargs: int                      # declared parameter count
    params: Tuple[Tuple[int, int], ...]  # (type tag, kind) raw, in order
    result_tag: Optional[int]       # None for procedures
    arg_bytes: Optional[int]        # stack bytes the callee pops
    returns_bool: bool              # result tag is Boolean
    build: str                      # provider build label
    source: str                     # repo-relative provider file


def type_name_70(tag: int) -> Optional[str]:
    """Pascal name of a scalar type tag, else None."""
    return _TYPE_NAMES_70.get(tag)


def signature_text(unit: str, name: str) -> str:
    """`(A: Word)`-style parameter list, or "" when unspellable.

    Parameter names are positional (libraries never store
    them); unknown type tags fail closed to a bare procedure.
    """
    sig = signatures_for(unit, name)
    if sig is None or sig.nargs == 0 or len(sig.params) != sig.nargs:
        return ""
    parts = []
    for pos, (tag, kind) in enumerate(sig.params):
        tname = type_name_70(tag)
        if tname is None or pos >= 26:
            return ""
        pname = chr(ord("A") + pos)
        parts.append(f"{'var ' if kind == _VAR_KIND else ''}"
                     f"{pname}: {tname}")
    return "(" + "; ".join(parts) + ")"


def _retf_bytes(tpu: Tpu, entry: int) -> Optional[int]:
    """Stack bytes the entry's body pops, else None.

    Best-effort from the linked body: the first `retf` wins
    (bare `retf` pops nothing); an unconditional jump first
    means shared/tail code, so nothing is claimed. Never worse
    than shape-alone matching: a wrong count only fails closed.
    """
    if entry < 0 or entry >= len(tpu.entries):
        return None
    slot = tpu.entries[entry]
    if slot.block is None:
        return None
    code = tpu.blocks[slot.block].code
    insns = disassemble(bytes(code[slot.offset:slot.offset + 256]),
                        slot.offset, set())
    for ins in insns:
        if (ins.id == X86_INS_RETF and not _has_pfx(ins.raw, b"\xf2")):
            if len(ins.raw) == 1:
                return 0
            if len(ins.raw) == 3 and ins.raw[:1] == b"\xca":
                return int.from_bytes(ins.raw[1:3], "little")
            return None
        if (ins.id == X86_INS_JMP and not _has_pfx(ins.raw, b"\xf2")):
            return None
    return None


def _arg_bytes(tpu: Tpu, entry: int, nargs: int,
               params: Tuple[Tuple[int, int], ...]) -> Optional[int]:
    """Stack argument bytes: callee cleanup first, anchors after."""
    if nargs == 0:
        return 0
    retf = _retf_bytes(tpu, entry)
    if retf is not None:
        return retf
    if len(params) == nargs:
        if all(kind == _VAR_KIND for _, kind in params):
            return 4 * nargs
        if nargs == 1 and params[0][0] in _TYPE_NAMES_70:
            return 2
    return None


def _signatures_70(tpu: Tpu, img: bytes, unit: str, build: str,
                   source: str) -> List[Signature]:
    """Declared signatures of one 7.x unit image."""
    hdr = tpu.hdr
    table = hdr["full_hash"] or hdr["hashtable"]
    iface = {off for off, *_ in _hash_objects(img, hdr["hashtable"])}
    by_entry = {}
    for proc in tpu.procs:
        by_entry.setdefault((proc.name, proc.in_interface), proc.entry)
    out = []
    for off, typ, name, info in _hash_objects(img, table):
        if typ != PROC_ID["7.0"] or off not in iface:
            continue
        rec = img[info:info + 128]
        nargs = int.from_bytes(rec[22:24], "little")
        if nargs > 16 or len(rec) < 24 + 5 * nargs:
            continue
        result = int.from_bytes(rec[18:20], "little") \
            if rec[18:22] != b"\x00\x00\x00\x00" else None
        params = tuple(
            (int.from_bytes(rec[24 + 5 * k:26 + 5 * k], "little"),
             rec[28 + 5 * k])
            for k in range(nargs))
        entry = by_entry.get((name, True), -1)
        out.append(Signature(
            unit=unit, name=name, entry=entry, nargs=nargs,
            params=params, result_tag=result,
            arg_bytes=_arg_bytes(tpu, entry, nargs, params),
            returns_bool=result == BOOLEAN_TAG_70,
            build=build, source=source))
    return out


def _signatures_55(tpu: Tpu, unit: str, build: str,
                   source: str) -> List[Signature]:
    """Names, counts, and entries of one 5.5 unit image.

    The 5.5 declaration layout is unmapped, so params stay
    opaque; arities still come from callee cleanup.
    """
    out = []
    for proc in tpu.procs:
        if not proc.in_interface:
            continue
        out.append(Signature(
            unit=unit, name=proc.name, entry=proc.entry,
            nargs=proc.num_args, params=(),
            result_tag=None,
            arg_bytes=_arg_bytes(tpu, proc.entry, proc.num_args, ()),
            returns_bool=False, build=build, source=source))
    return out


_CACHE_VERSION = 1
_CACHE_FILENAME = "signatures.json"


def cache_path(build_dir: Optional[Path] = None) -> Path:
    """Cache file for extracted signatures (build/ by default)."""
    base = Path(build_dir) if build_dir is not None else \
        repo_root() / "build"
    return base / _CACHE_FILENAME


def _provider_files() -> List[Tuple[Path, str]]:
    """(absolute path, repo-relative name) of supplied libraries."""
    out = []
    for root, _ in stockunits._toolchain_roots():
        for filename in ("TURBO.TPL", "TPP.TPL", "TPW.TPL", "MATH.TPU"):
            path = root / filename
            if path.is_file():
                try:
                    repo_relative = str(path.relative_to(repo_root()))
                except ValueError:
                    repo_relative = str(path)
                out.append((path, repo_relative))
    out.sort(key=lambda item: item[1])
    return out


def _manifest() -> List[Dict[str, str]]:
    """Current provider hashes, for cache validation."""
    manifest = []
    for path, repo_relative in _provider_files():
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            continue
        manifest.append({"path": repo_relative, "sha256": digest})
    return manifest


def _signature_to_json(sig: "Signature") -> Dict:
    return {
        "unit": sig.unit,
        "name": sig.name,
        "entry": sig.entry,
        "nargs": sig.nargs,
        "params": [[tag, kind] for tag, kind in sig.params],
        "result_tag": sig.result_tag,
        "arg_bytes": sig.arg_bytes,
        "build": sig.build,
        "source": sig.source,
    }


def _signature_from_json(record: Dict) -> Optional["Signature"]:
    try:
        params = tuple((int(tag), int(kind)) for tag, kind in record["params"])
        result = record["result_tag"]
        arg_bytes = record["arg_bytes"]
        return Signature(
            unit=str(record["unit"]), name=str(record["name"]),
            entry=int(record["entry"]), nargs=int(record["nargs"]),
            params=params,
            result_tag=None if result is None else int(result),
            arg_bytes=None if arg_bytes is None else int(arg_bytes),
            returns_bool=(None if result is None else int(result))
            == BOOLEAN_TAG_70,
            build=str(record["build"]), source=str(record["source"]))
    except (KeyError, TypeError, ValueError):
        return None


def _save_cache(path: Path, sigs: Tuple["Signature", ...]) -> None:
    """Write records plus the provider manifest, atomically."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({
            "version": _CACHE_VERSION,
            "inputs": _manifest(),
            "signatures": [_signature_to_json(sig) for sig in sigs],
        }, sort_keys=True)
        tmp = path.parent / (path.name + ".tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def _load_cache(path: Path) -> Optional[Tuple["Signature", ...]]:
    """Cached records when the manifest still matches, else None."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict) or payload.get("version") != _CACHE_VERSION:
        return None
    if payload.get("inputs") != _manifest():
        return None
    records = payload.get("signatures")
    if not isinstance(records, list):
        return None
    out = []
    for record in records:
        sig = _signature_from_json(record) \
            if isinstance(record, dict) else None
        if sig is None:
            return None
        out.append(sig)
    return tuple(out)


@lru_cache(maxsize=8)
def _extract_cached(force: bool, cache: Optional[str]
                    ) -> Tuple["Signature", ...]:
    path = Path(cache) if cache is not None \
        else cache_path()
    if not force:
        hit = _load_cache(path)
        if hit is not None:
            return hit
    sigs = _extract_live()
    _save_cache(path, sigs)
    return sigs


def extract_signatures(*, force: bool = False,
                       cache: Optional[Path] = None
                       ) -> Tuple["Signature", ...]:
    """Signatures of every unit in the supplied libraries.

    Supplied libraries are the bundled toolchains (TP 7.0, 7.01,
    5.5, BPL70N16); more drop in by extending the roots below.
    One record per (source, unit, name, build), sorted. Results
    reuse the build/ cache while provider hashes match;
    `force` re-extracts unconditionally (de.py
    --force-extract-signatures).
    """
    key = None if cache is None else str(Path(cache))
    return _extract_cached(force, key)


def _extract_live() -> Tuple["Signature", ...]:
    found: List[Signature] = []
    for root, build in stockunits._toolchain_roots():
        for filename in ("TURBO.TPL", "TPP.TPL", "TPW.TPL", "MATH.TPU"):
            path = root / filename
            try:
                data = path.read_bytes()
            except OSError:
                continue
            try:
                repo_relative = str(path.relative_to(repo_root()))
            except ValueError:
                repo_relative = str(path)
            for fileoff, unit in stockunits._iter_tpus(data):
                if unit.name == "System":
                    continue
                img = data[fileoff:]
                if unit.version == "7.0":
                    found.extend(_signatures_70(
                        unit, img, unit.name, build, repo_relative))
                # 5.5 (and unknown) layouts: names and counts only.
                elif unit.version == "5.5":
                    found.extend(_signatures_55(
                        unit, unit.name, build, repo_relative))
    found.sort(key=lambda s: (s.source, s.unit, s.name, s.build))
    return tuple(found)


def signatures_for(unit: str, name: str) -> Optional[Signature]:
    """The agreeing record for one routine, else None.

    Every provider build must agree on arity and return type;
    stock tables are identical across 7.0/7.01, so this fires,
    while a patched or toolchain-foreign layout keeps its
    anonymous shape instead.
    """
    cands = [s for s in extract_signatures()
             if s.unit == unit and s.name == name]
    if not cands:
        return None
    first = cands[0]
    if any((s.nargs, s.params, s.result_tag, s.arg_bytes)
           != (first.nargs, first.params, first.result_tag,
               first.arg_bytes) for s in cands[1:]):
        return None
    return first


def signatures_for_segment(unit: str, entries: Dict[int, str]
                           ) -> Dict[int, Signature]:
    """Offset-keyed signatures for one segment's entries.

    Entries without a library signature (a user unit's own
    P-numbers) stay absent; callers convert those on shape
    alone where their layout allows.
    """
    out = {}
    for off, name in entries.items():
        sig = signatures_for(unit, name)
        if sig is not None:
            out[off] = sig
    return out
