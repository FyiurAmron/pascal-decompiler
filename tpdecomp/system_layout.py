"""Preserve a linked System layout through the compiler's implicit unit."""
from __future__ import annotations

import re
import struct
from typing import Collection, Dict, Optional, Union

from ._accel import _enabled, _rust
from .ledger import SYSTEM_LINK_FILE, SYSTEM_LINK_NOTE, _SYSTEM_ALIAS
from .mz import parse_mz
from .stockunits import _mask_positions, extract_tpl_units
from .tpu import Tpu, _up16, parse_tpu

Bundle = Dict[str, Union[str, bytes]]


def coalesce_startup(blob: bytes, selected: Collection[int]) -> bytes:
    if _enabled():
        return _rust.coalesce_startup(blob, selected)
    return _coalesce_startup_py(blob, selected)


def _coalesce_startup_py(blob: bytes, selected: Collection[int]) -> bytes:
    """Fold code blocks into startup, keeping the compiler's entry IDs."""
    unit = parse_tpu(blob)
    if unit.version != "7.0" or 0 not in selected:
        raise ValueError("System coalescing requires a TP 7.x startup block")
    hdr = unit.hdr
    kept = [block for block in unit.blocks if block.index in selected]
    base = {}
    size = 0
    for block in kept:
        base[block.index] = size
        size += block.size

    out = bytearray(blob)
    for entry in unit.entries:
        if entry.block in base:
            struct.pack_into("<HH", out, hdr["entry_pts"] + 8 * entry.index + 4,
                             0, base[entry.block] + entry.offset)

    code = []
    relocs = []
    for block in unit.blocks:
        members = kept if block.index == 0 else (
            [] if block.index in selected else [block])
        first_reloc = len(relocs)
        for member in members:
            code.append(member.code)
            for reloc in member.relocs:
                target, offset = reloc.rblock, reloc.roffset
                if reloc.rtype == 0x50 and not reloc.unit_num \
                        and target % 8 == 0 and target // 8 in base:
                    # CS constants are addressed by code block, not entry ID.
                    offset += base[target // 8]
                    target = 0
                relocs.append(struct.pack(
                    "<BBHHH", reloc.unit_num, reloc.rtype, target, offset,
                    reloc.offset + base.get(member.index, 0)))
        struct.pack_into("<HH", out, hdr["code_blocks"] + 8 * block.index + 2,
                         sum(member.size for member in members),
                         8 * (len(relocs) - first_reloc))

    start = _up16(hdr["sym_size"])
    reloc_start = start + _up16(hdr["code_size"]) + _up16(hdr["const_size"])
    out[start:start + hdr["code_size"]] = b"".join(code)
    out[reloc_start:reloc_start + hdr["reloc_size"]] = b"".join(relocs)
    return bytes(out)


def _stock_placements(unit: Tpu, segment: bytes) -> Optional[Dict[int, int]]:
    if _enabled() and isinstance(unit, _rust.Tpu):
        return _rust.stock_placements(unit, segment)
    return _stock_placements_py(unit, segment)


def _stock_placements_py(unit: Tpu, segment: bytes) -> Optional[Dict[int, int]]:
    """Match a tiled subsequence of stock blocks, including short blocks."""
    placed = {}
    cursor = 0
    for block in unit.blocks:
        end = cursor + block.size
        if not block.size or end > len(segment):
            continue
        mask = _mask_positions(block.code, [(r.offset, r.rtype)
                                            for r in block.relocs])
        if all(pos in mask or value == segment[cursor + pos]
               for pos, value in enumerate(block.code)):
            placed[block.index] = cursor
            cursor = end
    if 0 in placed and _up16(cursor) == len(segment) and not any(segment[cursor:]):
        return placed
    return None


def stock_coverage(data: bytes, stock_exe: bytes, original_para: int,
                   stock_para: int, library: bytes):
    if _enabled():
        return _rust.stock_coverage(
            data, stock_exe, original_para, stock_para, library)
    return _stock_coverage_py(data, stock_exe, original_para, stock_para, library)


def _stock_coverage_py(data: bytes, stock_exe: bytes, original_para: int,
                       stock_para: int, library: bytes):
    """Original block and direct-call coverage in an unmodified-TPL link."""
    stock = next((blob for name, _, blob in extract_tpl_units(library)
                  if name.lower() == "system"), None)
    if stock is None:
        return None
    unit = parse_tpu(stock)
    original = parse_mz(data)
    linked = parse_mz(stock_exe)
    original_end = dict(original.relocation_segment_ranges()).get(original_para)
    stock_end = dict(linked.relocation_segment_ranges()).get(stock_para)
    if original_end is None or stock_end is None:
        return None
    required = _stock_placements_py(
        unit, original.image[original_para * 16:original_end * 16])
    kept = _stock_placements_py(unit, linked.image[stock_para * 16:stock_end * 16])
    if required is None or kept is None:
        return None
    missing = sorted(required.keys() - kept.keys())
    calls = unavailable = 0
    for site in original.reloc_linear():
        # Only direct far calls in application code before System. A
        # relocated segment immediate follows the opcode and target offset.
        if not 3 <= site < original_para * 16 \
                or original.image[site - 3] != 0x9A \
                or original.word(site) != original_para:
            continue
        target = original.word(site - 2)
        if any(offset <= target < offset + unit.blocks[i].size
               for i, offset in required.items()):
            calls += 1
            unavailable += any(required[i] <= target
                               < required[i] + unit.blocks[i].size
                               for i in missing)
    return {"kept": len(required) - len(missing), "required": len(required),
            "missing": missing, "calls": calls, "calls_to_missing": unavailable,
            "byte_perfect": stock_exe == data}


_FILLER = re.compile(
    r"^  (?:F[0-9A-F]{4}: (Integer|Word|array\[0\.\.(\d+)\] of Byte);"
    r" \{ unreferenced gap at ds:([0-9A-F]+)h \}|"
    r"P0050: Word; \{ pads TPC's ds:0050h base to ds:0052h [^\n]*\})\n",
    re.M)
_DS_BYTE = re.compile(r"^ +(?:mov|cmp) [^\n]*\bbyte ptr \[([0-9A-F]+)h\]", re.M)


def _restore_prefix(files: Bundle, main_file: str, prefix: bytes,
                    stack: int) -> Optional[Bundle]:
    if _enabled():
        return _rust.restore_prefix(files, main_file, prefix, stack)
    return _restore_prefix_py(files, main_file, prefix, stack)


def _restore_prefix_py(files: Bundle, main_file: str, prefix: bytes,
                       stack: int) -> Optional[Bundle]:
    """Replace generated low fillers with referenced initialized bytes."""
    # The two leading zero bytes are already allocated by the toolchain.
    if len(prefix) <= 2 or prefix[:2] != bytes(2):
        return None
    limit = len(prefix) + 0x50
    result = dict(files)
    covered = set()
    owner = None
    for filename, text in files.items():
        if not filename.endswith(".PAS") or not isinstance(text, str):
            continue
        remove = []
        for match in _FILLER.finditer(text):
            _, upper, start = match.groups()
            offset = int(start, 16) if start else 0x50
            size = int(upper) + 1 if upper is not None else 2
            if 0x50 <= offset < offset + size <= limit:
                covered.update(range(offset, offset + size))
                remove.append(match.group())
        if not remove:
            continue
        for line in remove:
            text = text.replace(line, "", 1)
        result[filename] = text
        reference = next((m for m in _DS_BYTE.finditer(text)
                          if 2 <= int(m[1], 16) < len(prefix)), None)
        if reference is not None and "\nvar\n" in text:
            owner = filename, reference
    if owner is None or covered != set(range(0x50, limit)):
        return None
    filename, reference = owner
    text = result[filename]
    at, end = reference.span(1)
    relative = int(reference[1], 16) - 2
    text = text[:at] + f"LinkedDataPrefix + 0{relative:X}" + text[end:]
    payload = prefix[2:]
    lines = [", ".join(f"${value:02X}" for value in payload[i:i + 16])
             for i in range(0, len(payload), 16)]
    declaration = (
        f"\nconst\n  LinkedDataPrefix: array[0..{len(payload) - 1}] of Byte = (\n"
        + ",\n".join("    " + line for line in lines) + ");\nvar\n"
    )
    result[filename] = text.replace("\nvar\n", declaration, 1)
    main = result[main_file]
    # The generated main's first var section can now be empty.
    main = re.sub(r"\nvar\n(?:  \{[^}]*\}\n)?(?=\{\$S-\})", "\n", main, count=1)
    if stack != 16384 and 1024 <= stack <= 65520:
        main = re.sub(r"^(program [^;\n]+;)$",
                      rf"\1\n{{$M {stack},0,655360}}", main, count=1, flags=re.M)
    result[main_file] = main
    return result


def recovered_bundle(data: bytes, files: Bundle, main_file: str, alias: str,
                     library: bytes) -> Optional[Bundle]:
    if _enabled():
        return _rust.recovered_bundle(data, files, main_file, alias, library)
    return _recovered_bundle_py(data, files, main_file, alias, library)


def _recovered_bundle_py(data: bytes, files: Bundle, main_file: str, alias: str,
                         library: bytes) -> Optional[Bundle]:
    """Offer an exact-link candidate for a stock-layout System alias."""
    if not re.fullmatch(r"TPD[0-9A-F]{4}", alias) or "SYSTEM.TPU" in files:
        return None
    paragraph = int(alias[3:], 16)
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges()).get(paragraph)
    if end is None:
        return None
    stock = next((blob for name, _, blob in extract_tpl_units(library)
                  if name.lower() == "system"), None)
    if stock is None:
        return None
    unit = parse_tpu(stock)
    segment = mz.image[paragraph * 16:end * 16]
    placed = _stock_placements_py(unit, segment)
    if placed is None:
        return None
    # A live DS constant fixup gives the base of System's first const block.
    bases = {
        struct.unpack_from("<H", segment, offset + r.offset)[0] - r.roffset
        for block, offset in placed.items() for r in unit.blocks[block].relocs
        if r.rtype == 0xD0 and not r.unit_num and not r.rblock
    }
    if len(bases) != 1:
        return None
    prefix_size = bases.pop()
    data_segment = mz.image[end * 16:]
    if not unit.const_blocks or not 2 < prefix_size < len(data_segment) \
            or not data_segment[prefix_size:].startswith(unit.const_blocks[0].data):
        return None
    if any(end * 16 <= site < end * 16 + prefix_size
           for site in mz.reloc_linear()):
        return None
    result = _restore_prefix_py(files, main_file, data_segment[:prefix_size], mz.sp)
    if result is not None:
        stem = SYSTEM_LINK_FILE[:-4]
        if any(name.split(".", 1)[0].upper() == stem for name in result):
            return None
        wrapper = result.pop(alias + ".PAS")
        result[stem + ".OBJ"] = result.pop(alias + ".OBJ")
        wrapper = wrapper.replace(
            "{ " + _SYSTEM_ALIAS + " }",
            f"{SYSTEM_LINK_NOTE}\n{{ original paragraph {paragraph:04X}h }}")
        result[SYSTEM_LINK_FILE] = wrapper
        for name, text in result.items():
            if name.endswith(".PAS") and isinstance(text, str):
                result[name] = re.sub(rf"\b{alias}\b", stem, text)
        result["SYSTEM.TPU"] = _coalesce_startup_py(stock, placed)
    return result
