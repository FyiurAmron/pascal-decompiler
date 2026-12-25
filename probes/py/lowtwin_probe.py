"""Twin probe: the 1-based low-table views are forced (vision_lowzero).

Same image, same tables, same uses; only the view bounds differ
(1-based U1 vs 0-based U0). TPC folds the lower bound into the
displacement and adds its string-element +2, so 1-based emits
exactly the game bases (0/0x2E/0x5B) while 0-based misses every
view by a uniform +2 (K0000 would need its field at offset -2).
Asserts per use pair: U1 names the game base with no dec before
the shift; U0 differs only in the add immediate, by exactly +2;
both images sit at para+2. Covers the observed bundle use
shapes only: whole-string reads with global and local word
indexes on all three views.

Run: PYTHONPATH=. python3 probes/py/lowtwin_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from tpdecomp import emu
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz
from tpdecomp.unit_reconstruct import low_data_unit_source

data = (ROOT / "corpus" / "OTCHLAN.EXE").read_bytes()
mz0 = parse_mz(data)
ds0 = max(mz0.reloc_targets()) * 16
TABLES = {0: (68, 2), 0x2E: (45, 2), 0x5B: (15, 3)}
raw = bytes(mz0.image[ds0 + 2:ds0 + 0x88])
assert len(raw) == 134

U1 = low_data_unit_source(raw, TABLES, "U1")
assert U1 is not None
assert "K0002: array[1..67] of string[1]" in U1
assert "K005E: array[1..14] of string[2]" in U1


def zero_based_unit_source(raw, tables, unit_name):
    """0-based twin of low_data_unit_source: fields sit exactly on bases."""
    variants = []
    used = set()
    for base, (count, factor) in sorted(tables.items()):
        if factor < 2 or count < 2:
            return None
        offset = base
        size = (count - 1) * factor
        if offset in used or offset + size > len(raw):
            return None
        used.add(offset)
        variants.append((offset, factor, count - 2, "K%04X" % base))
    if not variants:
        return None
    lines = [f"unit {unit_name};", "interface", "type",
             "  TLow = packed record", "    case Integer of",
             "      0: (Bytes: array[0..%d] of Byte);" % (len(raw) - 1)]
    for number, (offset, factor, count, name) in enumerate(variants, 1):
        pad = ""
        if offset:
            pad = f"Pad{offset:04X}: array[0..{offset - 1}] of Byte; "
        lines.append(
            f"      {number}: ({pad}{name}: array[0..{count}] of "
            f"string[{factor - 1}]);")
    lines.extend(["  end;", "const Low: TLow = (Bytes: ("])
    values = [str(byte) for byte in raw]
    for pos in range(0, len(values), 16):
        suffix = "," if pos + 16 < len(values) else ""
        lines.append("      " + ",".join(values[pos:pos + 16]) + suffix)
    lines.extend(["));", "implementation", "end.", ""])
    return "\n".join(lines)


U0 = zero_based_unit_source(raw, TABLES, "U0")
assert U0 is not None
assert "K0000: array[0..66] of string[1]" in U0
assert "Pad005B: array[0..90] of Byte" in U0
assert "K005B: array[0..13] of string[2]" in U0


def read_main(unit, view, width, prog, local):
    if local:
        return """program %s;
uses %s;
var S: string[%d];
procedure P;
var LI: Word;
begin
  LI := 1;
  S := %s.Low.%s[LI];
end;
begin
  P;
end.
""" % (prog, unit, width, unit, view)
    return """program %s;
uses %s;
var GI: Word;
    S: string[%d];
begin
  GI := 1;
  S := %s.Low.%s[GI];
end.
""" % (prog, unit, width, unit, view)


SPECS = [("K0000", 1, False, 0x00), ("K0000", 1, True, 0x00),
         ("K002E", 1, False, 0x2E), ("K005B", 2, False, 0x5B)]
MAINS = {}
for unit in ("U1", "U0"):
    for n, (view, width, local, _) in enumerate(SPECS, 1):
        tag = "Q%d%s%s" % (n, "L" if local else "G", unit[1])
        if unit == "U1":
            # The decompiler names a table by its first element.
            view = "K%04X" % (int(view[1:], 16) + width + 1)
        MAINS[tag] = read_main(unit, view, width, tag, local)

FAILED = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name, detail)
    if not cond:
        FAILED.append(name)


def arm_blob(exe):
    """Raw bytes from the index shift through the source push."""
    mz = parse_mz(exe)
    insns = [i for i in disassemble(bytes(mz.image), 0, set())
             if i.addr >= mz.cs * 16]
    texts = [i.text for i in insns]
    k = texts.index("shl di, 1")
    j = texts.index("push di", k)
    blob = b"".join(i.raw for i in insns[k:j + 1])
    window = texts[k:j + 1]
    return blob, window


def main():
    out = emu.compile_all("7.01", {"U1": U1, "U0": U0, **MAINS},
                             timeout=600)
    for n in ("U1", "U0", *MAINS):
        if f"{n}.EXE" not in out and f"{n}.TPU" not in out:
            log = out.get(f"{n}.LOG", b"").decode("latin1", "replace")
            check(n + " compiles", False, log[-200:])
    for n, (view, width, local, base) in enumerate(SPECS, 1):
        tag1 = "Q%d%s1" % (n, "L" if local else "G")
        tag0 = "Q%d%s0" % (n, "L" if local else "G")
        if f"{tag1}.EXE" not in out or f"{tag0}.EXE" not in out:
            continue
        blob1, win1 = arm_blob(out[f"{tag1}.EXE"])
        blob0, win0 = arm_blob(out[f"{tag0}.EXE"])
        want = "add di, %s" % (hex(base) if base else "0")
        check("%s 1-based names the game base" % view,
              want in win1, str(win1))
        check("%s no bound dec in arm" % view,
              not any(t.startswith("dec ") for t in win1))
        p1 = blob1.find(b"\x81\xc7")
        p0 = blob0.find(b"\x81\xc7")
        same = (p1 >= 0 and p0 >= 0
                and blob1[:p1] == blob0[:p0]
                and blob1[p1 + 4:] == blob0[p0 + 4:])
        imm1 = int.from_bytes(blob1[p1 + 2:p1 + 4], "little")
        imm0 = int.from_bytes(blob0[p0 + 2:p0 + 4], "little")
        check("%s 0-based misses by exactly +2" % view,
              same and imm0 - imm1 == 2,
              "%s vs %s" % (blob1.hex(" "), blob0.hex(" ")))
    for tag in ("U1", "U0"):
        for n, (view, _, _, _) in zip(
                (t for t in MAINS if t.endswith(tag[1])), SPECS):
            if f"{n}.EXE" not in out:
                continue
            mz = parse_mz(out[f"{n}.EXE"])
            at = bytes(mz.image).find(raw)
            if at >= 0:
                check("%s image at para+2" % n, at % 16 == 2,
                      hex(at))
                break
    if FAILED:
        print("FAILED:", FAILED)
        raise SystemExit(1)
    print("OK 1-based views forced, 0-based misses by +2")


main()
