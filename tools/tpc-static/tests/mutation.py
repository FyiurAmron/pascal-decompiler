"""Static TPC code/data and dispatch audit (Capstone 5).

python3 tools/tpc-static/tests/mutation.py [TPC.EXE [OUTPUT OUTDIR]]

No arguments checks all three local images. OUTPUT is never run. With an
OUTDIR, compare manifest.tsv starts and required dispatch edges. Additional
candidate edges are reported separately since a shared callback slot can
have a conservative union of targets. All addresses are load-relative hex.
The independent walk follows direct edges, relocated far transfers and the
specific tables below. Its write census excludes unresolved segment aliases,
DOS writes and paths outside this walk. It cannot certify immutable code.
"""

import csv
import hashlib
import struct
import sys
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_CS


VERSIONS = {
    "3155758683fc993653ad7076a0fa2b7d269d8838f4725f424b791f43dc56a909": "55",
    "970fa7aca0b85e773a9cabaca521b3790170297e797117d1312c00a30f2dd3e8": "70",
    "72211facc2159c758fd6db2a6076517568d82654f1a6b92539745af50274e3f0": "701",
}


def word(data, at):
    return struct.unpack_from("<H", data, at)[0]


def evidence(data, version):
    """Return half-open read-only data candidates and site -> known edges."""
    old = version == "55"
    delta = 13 if version == "701" else 0
    ranges = set()
    edges = {}

    def table(site, base, n, stride=2, skip=0, origin=0, field=None):
        ranges.add((origin + base, origin + base + skip + n * stride, "dispatch"))
        for i in range(n):
            slot = origin + base + skip + i * stride + (stride - 2 if field is None else field)
            edges.setdefault(origin + site, set()).add(origin + word(data, slot))

    # Option loop: MOV BX,imm; CS:[BX] = 0 terminates, ADD BX,3 on miss.
    site = 0xcb if old else 0xb6
    base = word(data, site - 23)
    n = 0
    while data[base + 3*n]:
        n += 1
    table(site, base, n, 3)
    ranges.add((base + 3*n, base + 3*n + 1, "sentinel"))

    # 9340/8200/820d reads count and stride, returns BX at matching key.
    keys = [(0x16e1, 0x16e8), (0x2fb8, 0x2fdc)] if old else [
            (0x270f - bool(delta), 0x2716 - bool(delta)),
            (0x270f - bool(delta), 0x2727 - bool(delta)),
            (0x7657 + delta, 0x7677 + delta)]
    for site in ([0x1f73, 0x3aa1, 0x45b9] if old else
                 [0x30dc - bool(delta), 0x9389 + delta, 0x9be2 + (35 if delta else 0)]):
        keys.append((site, word(data, site - 7)))
    for site, base in keys:
        table(site, base, data[base], data[base + 1], 2)

    # Jump arrays immediately followed by their first handler.
    for base in ([0x7ee3, 0x801b] if old else [0x2355, 0x23cf, 0x2524]):
        base -= bool(delta)
        table(base - 5, base, (word(data, base) - base) // 2)

    # Sixteen type codes, indexed by a doubled byte. The last site
    # chooses one of two handlers per type; the first seven pairs are zero.
    for site in ([0x2857, 0x7338, 0x4bd5] if old else
                 [0x3ce1 + (3 if delta else 0), 0x9f32 + (35 if delta else 0),
                  0xa53c + (35 if delta else 0)]):
        table(site, word(data, site + 3), 16)
    site = 0x65ac if old else 0x4177 + (3 if delta else 0)
    base = word(data, site + 3)
    ranges.add((site + 11, base + 28, "type masks and null slots"))
    table(site, base + 28, 18)

    # CS:[BX] is the handler, CS:[BX+2] a parameter, not another IP.
    for site, count in ([(0x4dd2, 40), (0x59fa, 49)] if old else
                        [(0x855 - bool(delta), 44), (0x1596 - bool(delta), 52)]):
        table(site, word(data, site + 3), count, 4, field=0)
    site = 0x6a44 if old else 0x47ba + (3 if delta else 0)
    table(site, word(data, site - 19), 10, 4, field=0)
    # TEST [DI+7],8 chooses the other MOV BX,imm before the common index.
    table(site, word(data, site - (45 if old else 78)), 10, 4, field=0)
    # PUSH CS:[BX+disp]; four register loads; RET dispatches arithmetic.
    site = 0x6a94 if old else 0x4812 + (3 if delta else 0)
    table(site, site + 1, 10)

    # LAHF ... SAHF; JMP BX enters six actual four-byte comparison stubs.
    # CS:XLAT at site-36h reads the separate opcode bytes before LAHF.
    site = 0x6dd1 if old else 0x4b92 + (3 if delta else 0)
    ranges.add((site - 30, site - 18, "CS:XLAT condition opcodes"))
    edges[site] = {site + 2 + i * 4 for i in range(6)}
    xlat = 0xa9de if old else 0x10c4d + (34 if delta else 0)
    source = word(data, xlat - 7) + (0 if old else (0xeed0 if delta else 0xeea0))
    ranges.add((source, source + 8, "CS:XLAT keys"))

    # OMF dispatch accepts even offsets 0..22h. Scanner maps punctuation
    # into 28 slots. Directive lookup returns twice the matched string index.
    for site, count in [(0x8c11 if old else 0x6a7a + delta, 18),
                        (0x941c if old else 0x82ec + delta, 28)]:
        table(site, word(data, site + 3), count)
    site = 0x970d if old else 0x85ea + delta
    first = pos = 0x9a8c if old else 0x8965 + delta
    n = 0
    while data[pos]:
        pos += 1 + data[pos]
        n += 1
    ranges.add((first, pos + 1 + 2*n, "directive names and masks"))
    table(site, word(data, site + 3), n)

    # MOV AX,handler; CALL save. Save pops the return IP, records SP/BP
    # and jumps to AX. The error path restores SP/BP and transfers separately.
    save = 0x1569 if old else 0x66b5 + (7 if delta else 0)
    resume = 0x15c4 if old else 0x670b + (7 if delta else 0)
    for p in range(3, min(len(data) - 2, 0xfffe)):
        if data[p] == 0xe8 and (p + 3 + word(data, p + 1)) & 65535 == save:
            if data[p - 3] == 0xb8:
                edges.setdefault(resume, set()).add(word(data, p - 2))
                edges.setdefault(save + (26 if old else 30), set()).add(p + 3)
    if old:
        # 59f5 loads AX from the second word. Handler 60d5 moves it to SI,
        # then 60fc reads CS:[SI+2]. Only these two entries use that handler.
        table(0x6162, 0x5b01, 2, 4)
        # 06ad..06ba tests all 128 words with REPE SCASW. JE bypasses
        # INT 21h/AH=25h installation of 06db. Do not seed 9090h as IP.
        if data[0x70b:0x80b] != b"\x90" * 256:
            raise ValueError("unexpected vector table")
        ranges.add((0x70b, 0x80b, "inactive interrupt table"))
        for site in [0xa919, 0xa921, 0xa92e, 0xa93b]:
            # Two groups of C7 06 disp16 imm16 callback assignments.
            slot = word(data, site + 2)
            for first in (0xb2c1, 0xb546):
                for p in range(first, first + 18, 6):
                    if word(data, p + 2) == slot:
                        edges.setdefault(site, set()).add(word(data, p + 4))
    else:
        # Direct stores into the two callback slots used by 3655/365f.
        for site in (0x3655, 0x365f):
            site += 3 if delta else 0
            pattern = b"\xc7\x06" + data[site + 2:site + 4]
            edges[site] = {word(data, p + 4) for p in range(site, site + 0x190)
                           if data.startswith(pattern, p)}
        for site, distances in [(0x9c25, (22, 15, 8)), (0xa3bb, (17, 10, 3))]:
            site += 35 if delta else 0
            edges[site] = {word(data, site - dist + 1) for dist in distances}
        # SI = 2*symbol kind. The handler words start at kind 4fh, not
        # at the nominal displacement a814h. The @ symbols have kinds 5c/5d.
        adjust = 35 if delta else 0
        table(0xa885 + adjust, 0xa8b2 + adjust, 15)
        ranges.add((0xaa7e + adjust, 0xaabc + adjust, "embedded @ symbols"))

        # 0c95:075a adds the table base to each signed displacement.
        # 0776 saves BX on the stack and 078f restores it before CALL BX.
        asm = 0xc970 if delta else 0xc950
        bias = 2 if delta else 0
        # The last four sites PUSH BX to dispatch via a later RET.
        for site, start in [(0x312, 0x326), (0x38a, 0x3aa), (0x3d3, 0x417),
                            (0x432, 0x4e0), (0x4f5, 0x50a), (0x51c, 0x52d),
                            (0x5a8, 0x5bd)]:
            pos = base = asm + start + bias
            while data[pos]:
                t = asm + ((start + bias + word(data, pos + 1)) & 0xffff)
                edges.setdefault(asm + site + bias, set()).add(t)
                pos += 3
            ranges.add((base, pos + 1, "relative dispatch"))
        edges[asm + 0xa07 + bias] = {asm + word(data, asm + p + bias + 1)
                                     for p in (0x9d8, 0x9e2, 0x9e9, 0x9f6)}
        # AND BX,7e permits 64 indices, but only 54 words precede the
        # MOV DI,imm; RET at 13e2. Do not seed that code as pointer data.
        table(0xb93 + bias, 0x1376 + bias, 54, origin=asm)
        origin = 0xeed0 if delta else 0xeea0
        shift = 14 if delta else 0
        # Count 4, stride 5: key and two near callbacks.
        table(0x94c - shift, 0x281 - shift, 4, 5, 2, origin)
        table(0x962 - shift, 0x281 - shift, 4, 5, 2, origin, field=1)
        ranges.add((origin + 0x297 - shift, origin + 0x29f - shift, "CS:XLAT keys"))
        table(0xd5e - shift, 0x29f - shift, 4, 3, 2, origin)
        for site, base in [(0xde9, 0x241), (0x1606, 0x261)]:
            table(site - shift, base - shift, 16, origin=origin)
        table(0x1828 - shift, 0x17fe - shift, 2, origin=origin)
        # MOV AX,imm; CALL 077a saves AX at [4fa8] before the loop.
        proc = 0x77a - shift
        edges[origin + 0x7a4 - shift] = {
            origin + word(data, origin + p - 2)
            for p in range(3, word(data, 1)*16 - origin - 2)
            if data[origin+p-3] == 0xb8 and data[origin+p] == 0xe8
            and (p + 3 + word(data, origin+p+1)) & 65535 == proc}
        # CX=16, DI=0, INC DI twice on each LOOP iteration.
        table(0x1b8b - shift, 0x16c6 - shift, 16, origin=origin)
        for start, size in [(0x2bf - shift, 8), (0x16e6 - shift, 0x118)]:
            ranges.add((origin + start, origin + start + size, "CS copy source"))
        for site, targets in [(0x3d2, [0x922, 0x92d, 0x939]), (0x595, [0x53d, 0x55f]),
                              (0x5ee, [0x53d]), (0x6a8, [0x55f]),
                              (0x4f4, [0x578, 0x56d]), (0x52e, [0x4df])]:
            edges[origin + site - shift] = {origin + t - shift for t in targets}
    return sorted(ranges), edges


def walk(data, header, relocs, edges):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_16)
    decoder.detail = True
    todo = [(header[11], header[10])]
    # MOV DX,handler; PUSH CS; POP DS; MOV AX,2523h; INT 21h.
    vector = data.index(b"\x0e\x1f\xb8\x23\x25\xcd\x21", 0, 64)
    todo.append((0, word(data, vector - 2)))
    for p in relocs:
        if p >= 3 and data[p - 3] in (0x9a, 0xea):
            todo.append((word(data, p), word(data, p - 2)))
    seen = {}
    while todo:
        seg, ip = todo.pop()
        base = seg * 16
        start = base + ip
        if start in seen:
            continue
        for i in decoder.disasm(data[start:base + 65536], ip):
            at = base + i.address
            if at in seen:
                break
            seen[at] = i
            for t in edges.get(at, ()):
                todo.append((seg, t - base))
            if i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL) or i.mnemonic.startswith("loop"):
                if i.operands[0].type == X86_OP_IMM:
                    dest = seg if len(i.operands) == 1 else i.operands[0].imm
                    todo.append((dest, i.operands[-1].imm & 65535))
            if i.mnemonic in ("ret", "retf", "iret", "hlt", "jmp", "ljmp"):
                break
            if i.bytes == b"\xcd\x21" and data[at - 2:at] == b"\xb4\x4c":
                break
    return seen


def compare_manifest(out, seen, edges, errors):
    rows = {}
    with (out / "manifest.tsv").open() as f:
        for row in csv.DictReader(f, delimiter="\t"):
            at = int(row["at"], 16)
            if at in rows:
                errors.append(f"{at:x}: duplicate manifest entry")
            rows[at] = row
            if row["kind"] == "trap":
                errors.append(f"{at:x}: trap")
    missing = seen.keys() - rows.keys()
    extra = rows.keys() - seen.keys()
    print(f"Manifest {out}: {len(rows)} starts, {len(missing)} missing, {len(extra)} extra")
    for label, offsets in [("missing", missing), ("extra", extra)]:
        if offsets:
            sample = " ".join(f"{p:x}" for p in sorted(offsets)[:12])
            errors.append(f"{label} starts ({len(offsets)}): {sample}")
    for site, targets in sorted(edges.items()):
        if site not in rows:
            continue
        actual = {int(p, 16) for p in rows[site]["targets"].split(",") if p}
        for t in sorted(targets - actual):
            errors.append(f"{site:x}: missing manifest edge to {t:x}")
        if actual - targets:
            print(f"{site:05x} additional candidates:", *(f"{t:x}" for t in sorted(actual - targets)))
    return set(rows)


def audit(path, out=None):
    raw = path.read_bytes()
    version = VERSIONS.get(hashlib.sha256(raw).hexdigest())
    if not version:
        raise ValueError(f"{path}: unrecognized TPC image")
    header = struct.unpack_from("<14H", raw)
    data = raw[16 * header[4]:]
    relocs = [16 * s + o for o, s in struct.iter_unpack(
        "<HH", raw[header[12]:header[12] + 4 * header[3]])]
    ranges, edges = evidence(data, version)
    seen = walk(data, header, relocs, edges)
    # These helpers pop the caller IP, change the stack and JMP through the
    # popped register. Use call fallthroughs as roots, never a synthetic RET.
    for site, i in seen.items():
        if i.mnemonic != "call" or i.operands[0].type != X86_OP_IMM:
            continue
        dest = site - i.address + (i.operands[0].imm & 65535)
        for signature, distance in [(b"\x5a\x33\xc9\x8e\x06", 40),
                                    (b"\x5a\x59\x5f\x26\x8f\x05", 8),
                                    (b"\x5b\xff\x36\xc2\x2c", 17),
                                    (b"\x5b\x8f\x06\xc4\x2c", 9)]:
            if data.startswith(signature, dest):
                edges.setdefault(dest + distance, set()).add(site + i.size)
    print(f"TPC {version}: {len(seen)} instruction starts; startup DS={word(data, 1):04x}; "
          f"{len(ranges)} data ranges; {len(edges)} dispatch sites")
    errors = []
    unresolved = []
    writes = []
    for at, i in sorted(seen.items()):
        if any(p in seen for p in range(at + 1, at + i.size)):
            errors.append(f"{at:x}: overlapping instruction decodes")
        if any(o.type == X86_OP_MEM and o.mem.segment == X86_REG_CS
               and o.access & cs.CS_AC_WRITE for o in i.operands):
            writes.append(f"{at:x}: explicit CS write {i.mnemonic} {i.op_str}")
        if i.bytes == b"\x0e" and data[at+1] in (7, 31):
            print(f"{at:05x} CS alias -> {'ES' if data[at+1] == 7 else 'DS'}")
        if i.bytes == b"\x26\xc7\x06\x00\x00MZ":
            print(f"{at:05x} MZ immediate -> ES:[0]")
        if i.bytes == b"\x2e\xd7":
            print(f"{at:05x} CS:XLAT")
        if (i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL)) and (
                i.operands[0].type != X86_OP_IMM and at not in edges):
            unresolved.append(f"{at:05x} unmodeled {i.mnemonic} {i.op_str}")
    print(f"Explicit CS writes: {len(writes)}; indirect calls/jumps without "
          f"candidates: {len(unresolved)}")
    errors.extend(writes)
    errors.extend(unresolved)
    starts = compare_manifest(out, seen, edges, errors) if out else set(seen)
    for lo, hi, kind in ranges:
        print(f"[{lo:05x},{hi:05x}) {kind}")
        for at in sorted(starts.intersection(range(lo, hi))):
            errors.append(f"{at:x}: instruction starts inside {kind}")
    for site, targets in sorted(edges.items()):
        print(f"{site:05x} ->", *(f"{t:05x}" for t in sorted(targets)))
        if site not in seen:
            errors.append(f"{site:x}: dispatch site outside independent walk")
        elif seen[site].mnemonic not in ("call", "jmp", "retf", "ret", "push") or not targets:
            errors.append(f"{site:x}: invalid dispatch evidence")
        if site in starts:
            for t in sorted(targets - starts):
                errors.append(f"{site:x}: missing target {t:x}")
    if errors:
        raise ValueError("\n".join(errors))


if __name__ == "__main__":
    if len(sys.argv) == 1:
        for name in VERSIONS.values():
            audit(Path(__file__).resolve().parents[2] / f"tp{name}" / "TPC.EXE")
    elif len(sys.argv) in (2, 4):
        audit(Path(sys.argv[1]), Path(sys.argv[3]) if len(sys.argv) == 4 else None)
    else:
        sys.exit(__doc__)
