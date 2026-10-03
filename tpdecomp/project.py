"""Multi-file TP 7.0 reconstruction for relocation-delimited executable segments."""
from __future__ import annotations

from typing import TYPE_CHECKING, Dict, Optional, Union

from .detect import detect
from .mz import parse_mz
from .omf import make_binary_object
from .reconstruct import _pascal_ident, reconstruct

if TYPE_CHECKING:
    from .tpu import SystemSymbols


def reconstruct_bundle(data: bytes, name: str = "PROG.EXE",
                       far_names: Optional["SystemSymbols"] = None,
                      ) -> Dict[str, Union[str, bytes]]:
    """Return a compilable multi-file TP 7.0 project with raw linked code segments.

    The main program is reconstructed as Pascal (see reconstruct()); every
    other relocation-delimited segment is stored in a BINOBJ-compatible OMF
    object so the compiler cannot add procedure returns or reinterpret
    embedded strings as instructions. References between extracted segments
    are emitted as OMF fixups and unit dependencies.
    """
    artifact = detect(data)
    if artifact.kind != "exe":
        raise ValueError("project bundles are currently supported for EXE inputs")
    if artifact.version != "7.0":
        raise NotImplementedError("multi-segment project bundles currently require TP 7.0")

    mz = parse_mz(data)
    ranges = mz.relocation_segment_ranges()
    referenced_segments = set()
    for segment, offset in mz.relocs:
        site = segment * 16 + offset
        if site + 2 <= len(mz.image):
            target = mz.word(site)
            if site >= 3 and mz.image[site - 3] == 0x9A:
                referenced_segments.add(target)
            elif target > mz.cs:
                referenced_segments.add(target)

    code_units = {}
    segment_bounds = {}
    for start_para, end_para in ranges:
        if start_para == mz.cs or start_para not in referenced_segments:
            continue
        start = start_para * 16
        end = min(end_para * 16, len(mz.image))
        unit_name = f"TPD{start_para:04X}"
        symbol = f"TPDR{start_para:04X}"
        code_units[start_para] = (unit_name, symbol)
        segment_bounds[start_para] = (start, end)

    if not code_units:
        raise ValueError("no relocation-delimited linked code segments found")

    dependencies = {segment: set() for segment in code_units}
    segment_relocations = {segment: {} for segment in code_units}
    for source_segment, (start, end) in segment_bounds.items():
        for relocation_segment, relocation_offset in mz.relocs:
            site = relocation_segment * 16 + relocation_offset
            if not start <= site or site + 2 > end:
                continue
            target_segment = mz.word(site)
            if target_segment not in code_units:
                continue
            segment_relocations[source_segment][site - start] = code_units[target_segment][1]
            if target_segment != source_segment:
                dependencies[source_segment].add(target_segment)

    # TPC resolves OMF external names while compiling a unit, so dependencies
    # must appear earlier in the bundle's source order.
    remaining = set(code_units)
    compile_order = []
    while remaining:
        ready = sorted(segment for segment in remaining
                       if not (dependencies[segment] & remaining))
        if not ready:
            raise ValueError("cyclic references between extracted code segments")
        compile_order.extend(ready)
        remaining.difference_update(ready)

    unit_sources = {}
    objects = {}
    for start_para in compile_order:
        unit_name, symbol = code_units[start_para]
        object_name = unit_name + ".OBJ"
        start, end = segment_bounds[start_para]
        unit_sources[unit_name + ".PAS"] = (
            f"unit {unit_name};\n"
            "interface\n"
            f"procedure {symbol};\n"
            f"{{$L {object_name}}}\n"
            "implementation\n"
            + ("uses " + ", ".join(code_units[target][0]
                                     for target in sorted(dependencies[start_para])) + ";\n"
               if dependencies[start_para] else "")
            + f"procedure {symbol}; external;\n"
            "end.\n"
        )
        objects[object_name] = make_binary_object(
            mz.image[start:end], symbol,
            segment_relocations=segment_relocations[start_para])

    main_source = reconstruct(data, name, code_units=code_units,
                              far_names=far_names)
    files: Dict[str, Union[str, bytes]] = {
        **unit_sources,
        _pascal_ident(name).upper() + ".PAS": main_source,
        **objects,
    }
    return files
