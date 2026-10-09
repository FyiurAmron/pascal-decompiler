"""Multi-file TP 7.0 reconstruction for linked executable segments."""
from __future__ import annotations

import re
import struct
from typing import TYPE_CHECKING, Callable, Dict, List, Optional, Set, Tuple, Union

from .detect import detect
from .disasm import Insn, disassemble
from .extract_signatures_from_tpus import signature_text, signatures_for, signatures_for_segment
from .mz import parse_mz
from .omf import make_binary_object
from .reconstruct import (_pascal_ident, _undeclared_data, _var_items, analyse,
                          reconstruct)
from .segments import (analyse_unit, proc_name, qualify_segments,
                       unit_init_entries)
from .stockunits import identify_stock_unit, match_stock_code, stock_entry_names
from .unit_reconstruct import (UnitSource, reconstruct_linked_unit,
                                refine_global_items, unit_var_evidence)

if TYPE_CHECKING:
    from .extract_signatures_from_tpus import Signature
    from .stockunits import StockCodeHit
    from .tpu import SystemSymbols


def link_objects(files: Dict[str, Union[str, bytes]]) -> Dict[str, bytes]:
    """Bundle OBJs actually linked: documentation-only units excluded.

    Units renamed with a leading underscore document an extracted
    segment (currently stock standard-library equivalents) instead
    of contributing code, so their objects never reach the linker.
    """
    return {filename: contents for filename, contents in files.items()
            if filename.endswith(".OBJ") and not filename.startswith("_")
            and isinstance(contents, bytes)}


def _propagate_eq_integers(data: bytes, paragraphs: List[int],
                           body: List[Insn],
                           items: List[Tuple[str, int, int]],
                           kinds: Dict[int, str]
                           ) -> Dict[int, str]:
    """Integer kinds through plain same-kind reg-compares, to fixpoint.

    A plain `mov ax, [A]` / `cmp ax, [B]` / short `je`-or-`jne`
    triple with no widening traffic proves same-kindness (probe
    MIXEQ in build/tmp/mixeq_probe.py: mixed Integer/Word
    equality widens to 32 bits in both orders and relations),
    so an Integer-known side evidences Integer for the other.
    Only word/unknown targets upgrade; longint/text/string
    members and byte arrays never do (their compares stay
    bytes). Main body plus decoded units feed the scan
    (pre-entry keeps its own gates); units the emitter rejects
    stay out, so the evidence never outruns it - same bar as
    unit_var_evidence. Bounded by the offset count (each round
    upgrades at least one).
    """
    mz = parse_mz(data)

    def triples(insns):
        out = []
        for n in range(len(insns) - 2):
            mov, cmp, jcc = insns[n], insns[n + 1], insns[n + 2]
            if mov.reloc or cmp.reloc or jcc.reloc:
                continue
            if not (mov.mnemonic == "mov" and mov.raw[:1] == b"\xa1"
                    and len(mov.raw) == 3):
                continue
            if not (cmp.mnemonic == "cmp" and cmp.raw[:2] == b"\x3b\x06"
                    and len(cmp.raw) == 4):
                continue
            if len(jcc.raw) != 2 or jcc.mnemonic not in ("je", "jne"):
                continue
            out.append((struct.unpack("<H", mov.raw[1:3])[0],
                        struct.unpack("<H", cmp.raw[2:4])[0]))
        return out

    pairs = list(triples(body))
    for paragraph in paragraphs:
        analysis = analyse_unit(data, paragraph)
        base = paragraph * 16
        segment = bytes(mz.image[base:base + analysis.size])
        relocs = {o for h, o in mz.relocs if h == paragraph}
        insns = []
        for start, end in analysis.spans:
            insns.extend(disassemble(segment[start + 3:end - 2],
                                     start + 3,
                                     {o for o in relocs
                                      if start + 3 <= o < end - 2}))
        pairs.extend(triples(sorted(insns, key=lambda i: i.addr)))
    layout = {}
    for kind, off, size in items:
        for o in range(off, off + size):
            layout[o] = kind
    grown = dict(kinds)
    while True:
        advanced = False
        for a, b in pairs:
            ka = grown.get(a, layout.get(a, "unknown"))
            kb = grown.get(b, layout.get(b, "unknown"))
            if ka == "integer" and kb in ("word", "unknown"):
                grown[b] = "integer"
                advanced = True
            elif kb == "integer" and ka in ("word", "unknown"):
                grown[a] = "integer"
                advanced = True
        if not advanced:
            return grown


def _demote_unreferenced_stdlib(
        files: Dict[str, Union[str, bytes]],
        code_units: Dict[int, Tuple[str, str]],
        kinds: Dict[int, str],
        extra_publics: Dict[int, Dict[str, int]]) -> Dict[str, Union[str, bytes]]:
    """Demote the stdlib unit no emitted source references to doc-only.

    The stdlib kind is the System segment: the segment holding
    the main program's System far-call target, or a TPL-verified
    code window (`qualify_segments`). Both routes have only ever
    produced System (BOMBKI 1C71h stock, OTCHLAN 1BAEh
    foreign-build yet TPL-window-matching) - pristine stock Crt
    provably stays unit (build/tmp/crtscope_probe.py), so the
    doc-only header names System outright.

    The linker provides the standard library implicitly: every
    `call TPDRxxxx + offh` the converters replace with a Pascal
    statement lowers to a call against that implicit unit, so a
    stock stdlib segment is only linked while raw references to
    it remain. Demand is the count of its public names (the
    segment-base symbol plus any merged filler publics, and
    qualified `UNIT.` references) in every other emitted PAS
    file; the unit's own stub declares them and never counts.
    At zero the pair keeps its bytes under an underscore
    prefix for debugging reference (`_TPDxxxx.PAS`/
    `_TPDxxxx.OBJ`, never linked - the Crt precedent:
    `link_objects` excludes underscore objects and the stub
    carries the doc-only header), while its unit name leaves
    every uses clause (generated from the original image's
    relocations, which outlive converted references).

    Only stdlib-kind segments are candidates: game units keep
    their objects while any structural reference exists, and
    doc-only demoted units are already excluded from the link.
    No BASM/Pascal spelling names implicit System internals
    (fresh SYSDROP probes: `uses System` is Duplicate
    identifier, `unit System` needs SYSTEM.TPS, a bare
    `external` without an OBJ is Error 46), so references can
    only vanish through conversion, never by repointing.
    """
    candidates = [para for para in code_units
                  if kinds.get(para) == "stdlib"]
    if not candidates:
        return files
    wanted: Dict[int, Set[str]] = {}
    for para in candidates:
        unit_name, symbol = code_units[para]
        wanted[para] = {symbol, unit_name + "."} | set(
            extra_publics.get(para, {}))
    others = {fn: content for fn, content in files.items()
              if isinstance(content, str)}
    demote: Dict[str, str] = {}
    for para in candidates:
        unit_name, _ = code_units[para]
        own = unit_name + ".PAS"
        if any(name in text
               for fn, text in others.items() if fn != own
               for name in wanted[para]):
            continue
        demote[unit_name] = "_" + unit_name
    if not demote:
        return files
    kept: Dict[str, Union[str, bytes]] = {}
    for fn, content in files.items():
        own = next((old for old in demote
                    if fn in (old + ".PAS", old + ".OBJ")), None)
        if own is not None:
            fn = demote[own] + fn[len(own):]
        if isinstance(content, str):
            lines = []
            for line in content.splitlines():
                match = re.match(r"^(\s*)uses\s+(.*?);\s*$", line)
                if match:
                    remaining = [entry for entry in
                                 (part.strip() for part in
                                  match.group(2).split(","))
                                 if entry and entry not in demote]
                    if not remaining:
                        continue
                    line = f"{match.group(1)}uses " + \
                        ", ".join(remaining) + ";"
                    lines.append(line)
                    continue
                if own is not None:
                    if line == f"unit {own};":
                        line = f"unit {demote[own]};"
                    elif line == f"{{$L {own}.OBJ}}":
                        line = f"{{$L {demote[own]}.OBJ}}"
                    elif line == ("{ standard library segment: binary object "
                                  "kept for linking, never decoded }"):
                        line = ("{ documentation only: stdlib System "
                                "equivalent, never linked }")
                lines.append(line)
            content = "\n".join(lines) + "\n"
        kept[fn] = content
    return kept


def reconstruct_bundle(data: bytes, name: str = "PROG.EXE",
                       far_names: Optional["SystemSymbols"] = None,
                       progress: Optional[Callable[[str], None]] = None,
                      ) -> Dict[str, Union[str, bytes]]:
    """Return a compilable multi-file TP 7.0 project with linked code segments.

    The main program is reconstructed as Pascal (see reconstruct()); opaque
    relocation-delimited segments are stored in BINOBJ-compatible OMF objects
    so the compiler cannot add procedure returns or reinterpret embedded
    strings as instructions. A narrowly verified unit procedure may instead
    be source-emitted. References between extracted segments are emitted as
    OMF fixups and unit dependencies. Padding tails
    (see segments.qualify_segments) merge into the preceding object and
    keep their name as an extra public; standard-library segments are
    annotated as never decoded. A selected, probe-verified procedure may
    instead be reconstructed as Pascal and BASM.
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
    demoted: Dict[int, str] = {}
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

    # Give each observed far-call entry a public Pascal unit name. A far
    # call is direct evidence that the offset is an entry, including the
    # frameless routines in 1C0Fh; the source emitter separately requires
    # a prologue-anchored frame before defining a native Pascal procedure.
    incoming: Dict[int, Set[int]] = {}
    for segment, offset in mz.relocs:
        site = segment * 16 + offset
        if site < 3 or site + 2 > len(mz.image) \
                or mz.image[site - 3] != 0x9A:
            continue
        target_segment = mz.word(site)
        if target_segment not in code_units:
            continue
        target_offset = int.from_bytes(mz.image[site - 2:site], "little")
        incoming.setdefault(target_segment, set()).add(target_offset)

    unit_entries: Dict[int, Dict[int, str]] = {}
    for paragraph in code_units:
        if kinds.get(paragraph) != "unit" or not incoming.get(paragraph):
            continue
        segment_start, segment_end = segment_bounds[paragraph]
        segment_size = segment_end - segment_start
        entries = {offset: proc_name(offset)
                   for offset in sorted(incoming[paragraph])
                   if 0 <= offset < segment_size}
        if entries:
            unit_entries[paragraph] = entries
            extra_publics[paragraph].update(
                {name: offset for offset, name in entries.items()})

    # Name observed entries inside stock-matched blocks with their real
    # procedure names. A code hit places a whole stock block, so its TPU
    # entries rebase to linked offsets (e.g. a Crt block 2 at 003Bh:
    # ClrScr at 01CCh, Delay at 02A8h, ...; a Dos block 1 at
    # zero: GetTime at 0036h). Patched bodies match nothing and keep
    # P-numbers; a name claimed by two units stays anonymous as well.
    code_hits: Dict[int, List["StockCodeHit"]] = {}
    proposed: Dict[int, Dict[int, str]] = {}
    for paragraph in code_units:
        if kinds.get(paragraph) not in ("unit", "stdlib"):
            continue
        start, end = segment_bounds[paragraph]
        hits = match_stock_code(
            mz.image[start:end],
            {offset for holder, offset in mz.relocs
             if holder == paragraph})
        code_hits[paragraph] = hits
        if kinds.get(paragraph) != "unit":
            continue
        if hits and paragraph in unit_entries:
            proposed[paragraph] = stock_entry_names(hits)
    claimed: Dict[str, int] = {}
    for paragraph, names in proposed.items():
        for offset, proc in names.items():
            if offset in unit_entries[paragraph]:
                claimed[proc] = claimed.get(proc, 0) + 1
    for paragraph, names in proposed.items():
        for offset, proc in names.items():
            if offset in unit_entries[paragraph] and claimed[proc] == 1:
                del extra_publics[paragraph][unit_entries[paragraph][offset]]
                unit_entries[paragraph][offset] = proc
                extra_publics[paragraph][proc] = offset

    # Stock library units whose every observed entry resolves to a
    # stock name link as the real thing: decoded and main code name
    # the real unit directly, while the extracted OBJ+PAS pair
    # survives under an underscore name as documentation only
    # (never linked). The traced init call needs no name (startup
    # invokes it by offset, and the real unit runs its own); any
    # other P-numbered entry - unit internals, patched bodies -
    # keeps the segment OMF-backed, since only a real name links.
    # No library is listed: stdlib segments never enter
    # demotion candidacy (their entries name segment bases for
    # raw call sites, not routines, so no stock name can
    # resolve them), and a patched body matches nothing at
    # its offsets, so both stay linked as extracted OMF by
    # the same rule that lets a clean unit through.
    inits = unit_init_entries(data)
    for paragraph in code_units:
        if kinds.get(paragraph) != "unit":
            continue
        units = {hit.unit for hit in code_hits.get(paragraph, [])}
        if len(units) != 1:
            continue
        entries = unit_entries.get(paragraph, {})
        init_off = inits.get(paragraph)
        if any(off != init_off and name == proc_name(off)
               for off, name in entries.items()):
            continue
        demoted[paragraph] = next(iter(units))
        unit_name, symbol = code_units[paragraph]
        code_units[paragraph] = ("_" + unit_name, symbol)

    # Per-segment extracted signatures, keyed like unit_entries:
    # matchers resolve arity and return types from call addresses
    # through these, never from name catalogues.
    seg_sigs: Dict[int, Dict[int, "Signature"]] = {}
    for paragraph in code_units:
        true_unit = demoted.get(paragraph, code_units[paragraph][0])
        seg_sigs[paragraph] = signatures_for_segment(
            true_unit, unit_entries.get(paragraph, {}))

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

    # Source-decode every unit whose literal runs and far procedures
    # pass the conservative emitter. The title unit keeps hosting the
    # program's synthetic data layout when it decodes (main already
    # names it); otherwise the first decoded unit hosts. Guests
    # reference the host vars qualified and gain a uses edge to it.
    _, main_split, system_seg, _, main_relocs = analyse(data)
    global_items = _var_items(data, main_split, main_relocs)
    decoded_units: Dict[int, UnitSource] = {}
    if global_items:
        candidates = []
        for paragraph, entries in unit_entries.items():
            if paragraph in demoted:
                continue
            if kinds.get(paragraph) != "unit":
                continue
            if set(extra_publics[paragraph]) != set(entries.values()):
                continue
            main_targets = []
            for holder, offset in mz.relocs:
                site = holder * 16 + offset
                if site + 2 > len(mz.image) or mz.word(site) != paragraph:
                    continue
                target_offset = int.from_bytes(mz.image[site - 2:site], "little")
                if holder == mz.cs:
                    main_targets.append((site, target_offset))
            # Calls from other units are fine (their references
            # resolve through the bundle's uses edges either way);
            # at least one main call keeps the entries live.
            if not main_targets:
                continue
            if any(site < 3 or mz.image[site - 3] != 0x9A
                   or target not in entries for site, target in main_targets):
                continue
            candidates.append(paragraph)
        # The title unit keeps hosting the shared vars when it
        # decodes (main already names it); otherwise the first
        # decoded unit in paragraph order hosts.
        ordered = sorted(candidates)
        if 0x1BC4 in ordered:
            ordered.remove(0x1BC4)
            ordered.insert(0, 0x1BC4)
        host_name: Optional[str] = None
        host_para: Optional[int] = None
        # Unit-evidenced word/integer kinds refine filler gaps upfront
        # so every emission (host included) shares one record. Units
        # the host-to-be would cycle on stay out of the evidence.
        cycled = set(dependencies.get(0x1BC4, ())) \
            if 0x1BC4 in ordered else set()
        merged: Dict[int, str] = {}
        for paragraph in ordered:
            if paragraph in cycled:
                continue
            for offset, kind in (
                    unit_var_evidence(data, paragraph) or {}).items():
                if kind == "integer" or offset not in merged:
                    merged[offset] = kind
        # Plain same-kind compares propagate Integer across units
        # (see _propagate_eq_integers): guests see the host's
        # interface types, so every emission must share them.
        merged = _propagate_eq_integers(
            data, [para for para in ordered if para not in cycled],
            list(main_split.body), global_items, merged)
        refined_items = refine_global_items(global_items, merged) \
            or list(global_items)
        # Entries TPC provides itself stay undeclared: the standard
        # files (application Texts are always Assigned; the pair never is)
        # and foreign-unit data inside filler gaps (see
        # _undeclared_data). Names keep resolving (implicit files,
        # numeric absolutes); only the host var block drops bytes.
        skip_vars: Set[int] = set()
        if system_seg is not None:
            from .helpers import shape_offsets
            bounds = dict(mz.relocation_segment_ranges())
            if system_seg in bounds:
                helpers = shape_offsets(
                    mz.image[system_seg * 16:bounds[system_seg] * 16])
                game_paras = [para for para in code_units
                              if kinds.get(para) == "unit"
                              and para not in demoted]
                foreign_paras = [para for para in code_units
                                 if kinds.get(para) != "unit"
                                 or para in demoted]
                skip_vars = _undeclared_data(data, main_split, main_relocs,
                                             refined_items, game_paras,
                                             foreign_paras, helpers)
        for paragraph in ordered:
            # A guest naming the host's vars closes a uses cycle
            # when the host already calls it (1BC4h calls Crt): such
            # a unit stays OMF-backed.
            if host_para is not None \
                    and paragraph in dependencies.get(host_para, ()):
                continue
            deps = [demoted.get(target, code_units[target][0])
                    for target in sorted(dependencies[paragraph])]
            if host_name is not None and host_name not in deps:
                deps = deps + [host_name]
            emission = reconstruct_linked_unit(
                data, paragraph, code_units[paragraph][0], deps,
                code_units, unit_entries, refined_items,
                globals_host=host_name, sigs=seg_sigs,
                skip_vars=skip_vars)
            if emission is not None:
                decoded_units[paragraph] = emission
                if host_name is None:
                    host_name = code_units[paragraph][0]
                    host_para = paragraph
                elif host_para is not None:
                    dependencies[paragraph].add(host_para)
        for paragraph, emission in decoded_units.items():
            for entry_name in unit_entries[paragraph].values():
                extra_publics[paragraph].pop(entry_name, None)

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
        if start_para in decoded_units:
            unit_sources[unit_name + ".PAS"] = decoded_units[start_para].source
            continue
        object_name = unit_name + ".OBJ"
        start, end = segment_bounds[start_para]
        extras = sorted(extra_publics[start_para])
        entry_names = set(unit_entries.get(start_para, {}).values())
        true_unit = demoted.get(start_para, unit_name)
        declarations = "".join(
            f"procedure {extra}"
            f"{signature_text(true_unit, extra)}; far;\n"
            if extra in entry_names
            else f"procedure {extra};\n"
            for extra in extras)
        external_declarations = "".join(
            f"procedure {extra}"
            f"{signature_text(true_unit, extra)}; external;\n"
            for extra in extras)
        stock_note = ""
        if kinds.get(start_para) in ("unit", "stdlib"):
            hits = identify_stock_unit(data, start_para)
            if hits:
                units = ", ".join(sorted({hit.unit for hit in hits}))
                builds = ", ".join(sorted({hit.build for hit in hits}))
                stock_note = f"{{ stock init match: {units} ({builds}) }}\n"
            else:
                hits_here = code_hits.get(start_para, [])
                if hits_here:
                    by_unit: Dict[str, Set[str]] = {}
                    for hit in hits_here:
                        by_unit.setdefault(hit.unit.lower(),
                                           (hit.unit, set()))[1].add(hit.build)
                    stock_note = ("{ stock code match: " + ", ".join(
                        f"{unit} ({', '.join(sorted(unit_builds))})"
                        for unit, unit_builds in sorted(
                            by_unit.values())) + " }\n")
        unit_sources[unit_name + ".PAS"] = (
            f"unit {unit_name};\n"
            + ("{ standard library segment: binary object kept "
               "for linking, never decoded }\n"
               if kinds.get(start_para) == "stdlib" else "")
            + (f"{{ documentation only: stdlib {demoted[start_para]} "
               f"equivalent, never linked }}\n"
               if start_para in demoted else "")
            + stock_note
            + "interface\n"
            f"procedure {symbol};\n"
            + declarations
            + f"{{$L {object_name}}}\n"
            "implementation\n"
            + ("uses " + ", ".join(code_units[target][0]
                                     for target in sorted(dependencies[start_para])) + ";\n"
               if dependencies[start_para] else "")
            + f"procedure {symbol}; external;\n"
            + external_declarations
            + "end.\n"
        )
        objects[object_name] = make_binary_object(
            mz.image[start:end], symbol,
            segment_relocations=segment_relocations[start_para],
            extra_publics=extra_publics[start_para] or None)

    host_name = None
    if decoded_units:
        host_para = next((para for para in decoded_units if para == 0x1BC4),
                         next(iter(decoded_units)))
        host_name = code_units[host_para][0]
    main_source = reconstruct(data, name, code_units=code_units,
                              far_names=far_names, progress=progress,
                              unit_entries=unit_entries,
                              global_unit=host_name, demoted=demoted,
                              sigs=seg_sigs)
    files: Dict[str, Union[str, bytes]] = {
        **unit_sources,
        _pascal_ident(name).upper() + ".PAS": main_source,
        **objects,
    }
    files = _demote_unreferenced_stdlib(files, code_units, kinds,
                                         extra_publics)
    if progress is not None:
        kind_names = sorted({kinds.get(para, "?") for para in segment_bounds})
        progress(f"bundle: {len(code_units)} units "
                 f"({', '.join(kind_names)}), {len(files)} files")
    return files
