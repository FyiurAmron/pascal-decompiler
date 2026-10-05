"""Multi-file TP 7.0 reconstruction for relocation-delimited executable segments."""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable, Dict, Optional, Union

from .detect import detect
from .mz import parse_mz
from .omf import make_binary_object
from .reconstruct import _pascal_ident, reconstruct
from .segments import qualify_segments

if TYPE_CHECKING:
    from .tpu import SystemSymbols


def reconstruct_bundle(data: bytes, name: str = "PROG.EXE",
                       far_names: Optional["SystemSymbols"] = None,
                       progress: Optional[Callable[[str], None]] = None,
                      ) -> Dict[str, Union[str, bytes]]:
    """Return a compilable multi-file TP 7.0 project with raw linked code segments.

    The main program is reconstructed as Pascal (see reconstruct()); every
    other relocation-delimited segment is stored in a BINOBJ-compatible OMF
    object so the compiler cannot add procedure returns or reinterpret
    embedded strings as instructions. References between extracted segments
    are emitted as OMF fixups and unit dependencies. Padding tails
    (see segments.qualify_segments) merge into the preceding object and
    keep their name as an extra public; standard-library segments are
    annotated as never decoded.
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

    kinds = {segment.paragraph: segment.kind
             for segment in qualify_segments(data)}
    extra_publics: Dict[int, Dict[str, int]] = {para: {} for para in code_units}
    host_of: Dict[int, int] = {}
    for start_para in [para for para, _ in ranges
                       if kinds.get(para) == "filler" and para in code_units]:
        hosts = [para for para in code_units if para < start_para]
        if not hosts:
            continue
        host = max(hosts)
        _, filler_end = segment_bounds[start_para]
        host_start, _ = segment_bounds[host]
        segment_bounds[host] = (host_start, filler_end)
        extra_publics[host][f"TPDR{start_para:04X}"] = \
            start_para * 16 - host_start
        host_of[start_para] = host
        del code_units[start_para]
        del segment_bounds[start_para]
        del extra_publics[start_para]

    symbols = {para: code_units[para][1] for para in code_units}
    symbols.update({para: f"TPDR{para:04X}" for para in host_of})
    dependencies = {segment: set() for segment in code_units}
    segment_relocations = {segment: {} for segment in code_units}
    for source_segment, (start, end) in segment_bounds.items():
        for relocation_segment, relocation_offset in mz.relocs:
            site = relocation_segment * 16 + relocation_offset
            if not start <= site or site + 2 > end:
                continue
            target_segment = mz.word(site)
            if target_segment not in symbols:
                continue
            segment_relocations[source_segment][site - start] = \
                symbols[target_segment]
            dep = host_of.get(target_segment, target_segment)
            if dep != source_segment and dep in code_units:
                dependencies[source_segment].add(dep)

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
        extras = sorted(extra_publics[start_para])
        unit_sources[unit_name + ".PAS"] = (
            f"unit {unit_name};\n"
            + ("{ standard library segment: binary object kept "
               "for linking, never decoded }\n"
               if kinds.get(start_para) == "stdlib" else "")
            + "interface\n"
            f"procedure {symbol};\n"
            + "".join(f"procedure {extra};\n" for extra in extras)
            + f"{{$L {object_name}}}\n"
            "implementation\n"
            + ("uses " + ", ".join(code_units[target][0]
                                     for target in sorted(dependencies[start_para])) + ";\n"
               if dependencies[start_para] else "")
            + f"procedure {symbol}; external;\n"
            + "".join(f"procedure {extra}; external;\n" for extra in extras)
            + "end.\n"
        )
        objects[object_name] = make_binary_object(
            mz.image[start:end], symbol,
            segment_relocations=segment_relocations[start_para],
            extra_publics=extra_publics[start_para] or None)

    main_source = reconstruct(data, name, code_units=code_units,
                              far_names=far_names, progress=progress)
    files: Dict[str, Union[str, bytes]] = {
        **unit_sources,
        _pascal_ident(name).upper() + ".PAS": main_source,
        **objects,
    }
    if progress is not None:
        kind_names = sorted({kinds.get(para, "?") for para, _ in segment_bounds})
        progress(f"bundle: {len(code_units)} units "
                 f"({', '.join(kind_names)}), {len(files)} files")
    return files
