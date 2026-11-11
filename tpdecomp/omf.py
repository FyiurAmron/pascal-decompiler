"""Small OMF writer for binary procedures accepted by Turbo Pascal's linker."""
from __future__ import annotations

import struct
from typing import Mapping, Optional


def _record(record_type: int, payload: bytes) -> bytes:
    """Build one 16-bit OMF record with its additive checksum."""
    if len(payload) > 0xFFFD:
        raise ValueError("OMF record payload is too large")
    header = bytes((record_type,)) + struct.pack("<H", len(payload) + 1)
    return header + payload + bytes(((-sum(header + payload)) & 0xFF,))


def make_binary_object(data: bytes, public_name: str, chunk_size: int = 0x400,
                      segment_relocations: Optional[Mapping[int, Optional[str]]] = None,
                      extra_publics: Optional[Mapping[str, int]] = None,
                      segment_name: str = "CODE",
                      segment_acbp: int = 0x28) -> bytes:
    """Create a BINOBJ-compatible OMF object containing an exact code byte stream.

    Turbo Pascal links the public symbol at offset zero without adding a procedure
    prologue or return instruction. `segment_relocations` maps word offsets to a
    public symbol whose segment base should be stored there. Use None for this
    object's own segment. Those words receive DOS loader relocation entries.
    `extra_publics` names further symbols at byte offsets in this object (one
    PUBDEF record holds all of them); a merged padding tail keeps its own name
    this way, so existing fixups naming it link unchanged. Empty data emits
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
    extra = dict(extra_publics or {})
    for symbol, offset in extra.items():
        if not symbol.isascii() or not symbol.isidentifier() or len(symbol) > 255:
            raise ValueError("extra publics must be ASCII Pascal identifiers")
        if symbol.upper() == public_name.upper():
            raise ValueError("extra public repeats the public symbol")
        if not 0 <= offset <= len(data):
            raise ValueError("extra public offset is outside the object data")
    if relocations and chunk_size > 0x400:
        raise ValueError("OMF fixup records support at most 1024 data bytes per chunk")
    if not segment_name.isascii() or len(segment_name) > 255:
        raise ValueError("segment_name must be ASCII of at most 255 bytes")
    if not isinstance(segment_acbp, int) or not 0 <= segment_acbp <= 0xFF:
        raise ValueError("segment_acbp must be one byte")

    name = public_name.upper().encode("ascii")
    external_names = sorted({target.upper() for target in relocation_targets.values()
                             if target is not None and target.upper() != public_name.upper()})
    public_blob = bytes((len(name),)) + name + b"\x00\x00\x00"
    for symbol in sorted(extra):
        symbol_name = symbol.upper().encode("ascii")
        public_blob += bytes((len(symbol_name),)) + symbol_name \
            + extra[symbol].to_bytes(2, "little") + b"\x00"
    seg_name = segment_name.encode("ascii")
    records = [
        _record(0x80, b"\x02::"),
        # BINOBJ's segment uses an empty segment name and the CODE class.
        _record(0x96, b"\x00" + bytes((len(seg_name),)) + seg_name
               + b"\x00"),
        _record(0x98, bytes((segment_acbp,))
               + struct.pack("<H", len(data)) + b"\x02\x01\x01"),
        _record(0x90, b"\x00\x01" + public_blob),
    ]
    external_indexes = {symbol: index for index, symbol in enumerate(external_names, 1)}
    if external_names:
        extdefs = b"".join(bytes((len(symbol),)) + symbol.encode("ascii") + b"\x00"
                            for symbol in external_names)
        records.append(_record(0x8C, extdefs))
    offset = 0
    while offset < len(data):
        end = min(offset + chunk_size, len(data))
        crossing = next((position for position in relocations
                         if offset < position < end and position + 2 > end), None)
        if crossing is not None:
            end = crossing
        contents = bytearray(data[offset:end])
        local_relocations = [position - offset for position in relocations
                             if offset <= position and position + 2 <= end]
        for position in local_relocations:
            contents[position:position + 2] = b"\0\0"
        records.append(_record(0xA0, b"\x01" + struct.pack("<H", offset)
                               + contents))
        if local_relocations:
            fixups = bytearray()
            for position in local_relocations:
                target = relocation_targets[offset + position]
                if target is None or target.upper() == public_name.upper():
                    fixdata, datum = 0x54, b"\x01"  # target SEGDEF 1, no displacement
                else:
                    fixdata = 0x56  # frame by target, target is EXTDEF, no displacement
                    datum = bytes((external_indexes[target.upper()],))
                # 16-bit base fixup (M=1), framed by and targeted at the segment base.
                fixups.extend((0xC8 | ((position >> 8) & 0x03), position & 0xFF,
                               fixdata))
                fixups.extend(datum)
            records.append(_record(0x9C, bytes(fixups)))
        offset = end
    records.append(_record(0x8A, b"\x00"))
    return b"".join(records)
