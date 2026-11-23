"""Small OMF writer for binary procedures accepted by Turbo Pascal's linker."""
from __future__ import annotations

import struct
from typing import Collection, Mapping, Optional

from ._accel import _enabled, _rust


def _record(record_type: int, payload: bytes) -> bytes:
    """Build one 16-bit OMF record with its additive checksum."""
    if len(payload) > 0xFFFD:
        raise ValueError("OMF record payload is too large")
    header = bytes((record_type,)) + struct.pack("<H", len(payload) + 1)
    return header + payload + bytes(((-sum(header + payload)) & 0xFF,))


def make_binary_object(data: bytes, public_name: str, chunk_size: int = 0x400,
                      public_offset: int = 0,
                      segment_relocations: Optional[Mapping[int, Optional[str]]] = None,
                      extra_publics: Optional[Mapping[str, int]] = None,
                      segment_name: str = "CODE",
                      segment_acbp: int = 0x28,
                      offset_relocations: Optional[Mapping[int, Optional[str]]] = None,
                      relative_relocations: Optional[Mapping[int, Optional[str]]] = None,
                      data_size: int = 0,
                      data_offsets: Collection[int] = (),
                      data_segments: Collection[int] = (),
                      fixup_order: Optional[Collection[int]] = None) -> bytes:
    """Create a BINOBJ-compatible OMF object containing an exact code byte stream.

    Routes to Rust unless disabled; the original below is the
    `TPDECOMP_RUST=0` fallback and the perf reference.
    """
    if _enabled():
        return _rust.make_binary_object(
            data, public_name, chunk_size, public_offset,
            segment_relocations, extra_publics, segment_name,
            segment_acbp, offset_relocations, relative_relocations,
            data_size, data_offsets, data_segments, fixup_order)
    return _make_binary_object_py(
        data, public_name, chunk_size, public_offset,
        segment_relocations, extra_publics, segment_name,
        segment_acbp, offset_relocations, relative_relocations,
        data_size, data_offsets, data_segments, fixup_order)


def _make_binary_object_py(data: bytes, public_name: str, chunk_size: int = 0x400,
                      public_offset: int = 0,
                      segment_relocations: Optional[Mapping[int, Optional[str]]] = None,
                      extra_publics: Optional[Mapping[str, int]] = None,
                      segment_name: str = "CODE",
                      segment_acbp: int = 0x28,
                      offset_relocations: Optional[Mapping[int, Optional[str]]] = None,
                      relative_relocations: Optional[Mapping[int, Optional[str]]] = None,
                      data_size: int = 0,
                      data_offsets: Collection[int] = (),
                      data_segments: Collection[int] = (),
                      fixup_order: Optional[Collection[int]] = None) -> bytes:
    """Original implementation; see `make_binary_object`.

    Turbo Pascal links the public symbol at `public_offset`
    without adding a procedure prologue or return instruction.
    `segment_relocations` maps word offsets to a
    public symbol whose segment base should be stored there. Use None for this
    object's own segment. Those words receive DOS loader relocation entries.
    `offset_relocations` maps word offsets to a public symbol whose 16-bit
    offset should be stored there (same target language; on-disk bytes are
    kept, so assembler-resolved values survive). `relative_relocations`
    maps near-call displacement words to their target the same way.
    `data_size` adds a second, BSS-style DATA segment (WORD PUBLIC, no
    LEDATA records) behind the code; `data_offsets`/`data_segments`
    list word offsets with offset/segment fixups to it (SEGDEF 2).
    The SEGDEF emits whenever the size is nonzero or fixups name
    it, so segment-only references keep their empty block.
    `fixup_order` lists every fixup word offset in emission order
    (TPC preserves it into the TPU reloc section); default ascending.
    `extra_publics` names
    further symbols at byte offsets in this object (one PUBDEF record holds
    all of them); a merged padding tail keeps its own name this way, so
    existing fixups naming it link unchanged. Empty data emits
    a symbol-only object (no LEDATA records): the System-alias shim links
    its publics at the next unit's address with zero-width code.
    `segment_name`/`segment_acbp` spell the LNAMES/SEGDEF pair for link
    placement experiments (see linkplace_probe.py); the defaults reproduce
    the historical BINOBJ-compatible bytes exactly.
    """
    if len(data) > 0xFFFF:
        raise ValueError("one OMF segment cannot exceed 65535 bytes")
    if not 1 <= chunk_size <= 0xFFF0:
        raise ValueError("chunk_size must be between 1 and 65520")
    if not public_name.isascii() or not public_name.isidentifier() or len(public_name) > 255:
        raise ValueError("public_name must be an ASCII Pascal identifier")
    if not 0 <= public_offset <= len(data):
        raise ValueError("public_offset is outside the object data")
    relocation_targets = dict(segment_relocations or {})
    relocations = sorted(relocation_targets)
    if any(offset < 0 or offset + 2 > len(data) for offset in relocations):
        raise ValueError("segment relocation offset is outside the object data")
    if any(offset < previous + 2 for previous, offset in zip(relocations, relocations[1:])):
        raise ValueError("segment relocation words must not overlap")
    for target in relocation_targets.values():
        if target is not None and (not target.isascii() or not target.isidentifier()
                                   or len(target) > 255):
            raise ValueError("relocation targets must be ASCII Pascal identifiers")
    offset_targets = dict(offset_relocations or {})
    offsets = sorted(offset_targets)
    if any(offset < 0 or offset + 2 > len(data) for offset in offsets):
        raise ValueError("offset relocation offset is outside the object data")
    for target in offset_targets.values():
        if target is not None and (not target.isascii() or not target.isidentifier()
                                   or len(target) > 255):
            raise ValueError("offset relocation targets must be ASCII Pascal identifiers")
    relative_targets = dict(relative_relocations or {})
    relatives = sorted(relative_targets)
    if any(offset < 0 or offset + 2 > len(data) for offset in relatives):
        raise ValueError("relative relocation offset is outside the object data")
    for target in relative_targets.values():
        if target is not None and (not target.isascii() or not target.isidentifier()
                                   or len(target) > 255):
            raise ValueError("relative relocation targets must be ASCII Pascal identifiers")
    if not isinstance(data_size, int) or data_size < 0 or data_size > 0xFFFF:
        raise ValueError("data_size must be between 0 and 65535")
    data_offs = sorted(data_offsets)
    data_segs = sorted(data_segments)
    if any(offset < 0 or offset + 2 > len(data)
           for offset in data_offs + data_segs):
        raise ValueError("data relocation offset is outside the object data")
    if any(offset < previous + 2
           for previous, offset in zip(sorted(relocations + offsets + relatives
                                              + data_offs + data_segs),
                                       sorted(relocations + offsets + relatives
                                              + data_offs + data_segs)[1:])):
        raise ValueError("relocation words must not overlap")
    has_data_refs = bool(data_offs or data_segs)
    emit_data = bool(data_size or has_data_refs)
    all_sites = relocations + offsets + relatives + data_offs + data_segs
    if fixup_order is None:
        order = sorted(all_sites)
    else:
        order = list(fixup_order)
        if sorted(order) != sorted(all_sites):
            raise ValueError("fixup_order must list every fixup word once")
    extra = dict(extra_publics or {})
    for symbol, offset in extra.items():
        if not symbol.isascii() or not symbol.isidentifier() or len(symbol) > 255:
            raise ValueError("extra publics must be ASCII Pascal identifiers")
        if symbol.upper() == public_name.upper():
            raise ValueError("extra public repeats the public symbol")
        if not 0 <= offset <= len(data):
            raise ValueError("extra public offset is outside the object data")
    if (relocations or offsets or relatives) and chunk_size > 0x400:
        raise ValueError("OMF fixup records support at most 1024 data bytes per chunk")
    if not segment_name.isascii() or len(segment_name) > 255:
        raise ValueError("segment_name must be ASCII of at most 255 bytes")
    if not isinstance(segment_acbp, int) or not 0 <= segment_acbp <= 0xFF:
        raise ValueError("segment_acbp must be one byte")

    name = public_name.upper().encode("ascii")
    external_names = sorted({target.upper()
                             for target in list(relocation_targets.values())
                             + list(offset_targets.values())
                             + list(relative_targets.values())
                             if target is not None and target.upper() != public_name.upper()})
    public_blob = bytes((len(name),)) + name \
        + public_offset.to_bytes(2, "little") + b"\x00"
    for symbol in sorted(extra):
        symbol_name = symbol.upper().encode("ascii")
        public_blob += bytes((len(symbol_name),)) + symbol_name \
            + extra[symbol].to_bytes(2, "little") + b"\x00"
    seg_name = segment_name.encode("ascii")
    lnames = b"\x00" + bytes((len(seg_name),)) + seg_name
    if emit_data:
        lnames += b"\x04DATA"
    lnames += b"\x00"
    records = [
        _record(0x80, b"\x02::"),
        # BINOBJ's segment uses an empty segment name and the CODE class.
        _record(0x96, lnames),
        _record(0x98, bytes((segment_acbp,))
               + struct.pack("<H", len(data)) + b"\x02\x01\x01"),
        _record(0x90, b"\x00\x01" + public_blob),
    ]
    if emit_data:
        # WORD PUBLIC DATA segment (SEGDEF 2), BSS-style: no
        # LEDATA, so TPC imports it as an uninitialised var
        # block behind the unit's own (see tpufixup_probe.py);
        # a zero length still emits (an empty block carrying
        # segment-only fixups, OVERLAY block 1).
        records.insert(3, _record(0x98, b"\x48"
                                    + struct.pack("<H", data_size)
                                    + b"\x03\x01\x01"))
    external_indexes = {symbol: index for index, symbol in enumerate(external_names, 1)}
    if external_names:
        extdefs = b"".join(bytes((len(symbol),)) + symbol.encode("ascii") + b"\x00"
                            for symbol in external_names)
        records.append(_record(0x8C, extdefs))
    offset = 0
    while offset < len(data):
        end = min(offset + chunk_size, len(data))
        crossing = next((position for position in relocations + offsets + relatives
                         if offset < position < end and position + 2 > end), None)
        if crossing is not None:
            end = crossing
        contents = bytearray(data[offset:end])
        local_relocations = [position - offset for position in relocations
                             if offset <= position and position + 2 <= end]
        for position in local_relocations:
            contents[position:position + 2] = b"\0\0"
        local_offsets = [position - offset for position in offsets
                         if offset <= position and position + 2 <= end]
        local_relatives = [position - offset for position in relatives
                           if offset <= position and position + 2 <= end]
        local_data_offs = [position - offset for position in data_offs
                           if offset <= position and position + 2 <= end]
        local_data_segs = [position - offset for position in data_segs
                           if offset <= position and position + 2 <= end]
        records.append(_record(0xA0, b"\x01" + struct.pack("<H", offset)
                               + contents))
        if local_relocations or local_offsets or local_relatives \
                or local_data_offs or local_data_segs:
            fixups = bytearray()
            kinds = {}
            for position in local_relocations:
                kinds[offset + position] = 0
            for position in local_offsets:
                kinds[offset + position] = 1
            for position in local_relatives:
                kinds[offset + position] = 2
            for position in local_data_offs:
                kinds[offset + position] = 3
            for position in local_data_segs:
                kinds[offset + position] = 4
            sites = [(site - offset, kinds[site]) for site in order
                     if site in kinds]
            for position, kind in sites:
                if kind == 1:
                    target = offset_targets[offset + position]
                    locat = 0xC4  # 16-bit offset fixup (M=1, Loc=1)
                elif kind == 2:
                    target = relative_targets[offset + position]
                    locat = 0x84  # self-relative displacement (M=0, Loc=1)
                elif kind == 3:
                    target, locat = None, 0xC4
                elif kind == 4:
                    target, locat = None, 0xC8
                else:
                    target = relocation_targets[offset + position]
                    locat = 0xC8  # 16-bit base fixup (M=1, Loc=2)
                if kind in (3, 4):
                    fixdata, datum = 0x54, b"\x02"  # target SEGDEF 2, no displacement
                elif target is None or target.upper() == public_name.upper():
                    fixdata, datum = 0x54, b"\x01"  # target SEGDEF 1, no displacement
                else:
                    fixdata = 0x56  # frame by target, target is EXTDEF, no displacement
                    datum = bytes((external_indexes[target.upper()],))
                fixups.extend((locat | ((position >> 8) & 0x03), position & 0xFF,
                               fixdata))
                fixups.extend(datum)
            records.append(_record(0x9C, bytes(fixups)))
        offset = end
    records.append(_record(0x8A, b"\x00"))
    return b"".join(records)
