"""Val over char elements (vision_valcharelem.md).

V1 is the vision as-written: `Val(A0[I], V, Code)` with a
value string param, a word index param, a local value word
and a global code word. V2 swaps the param for a local
string. H1 links V1 so the helpers identify by fingerprint.
A hit is the element load plus str_of_char feeding val_core
with a global code arm and a frame value store - the 0D57
Val game shape.

Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/valchar_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import parse_mz
from tpdecomp.tpu import parse_tpu

V1 = """unit V1;
interface
var Code: Word;
procedure P(A0: string; I: Word);
implementation
procedure P(A0: string; I: Word);
var V: Word;
begin
  V := 0;
  Val(A0[I], V, Code);
end;
end.
"""

V2 = """unit V2;
interface
var Code: Word;
procedure P(I: Word);
implementation
procedure P(I: Word);
var L: string; V: Word;
begin
  V := 0;
  L := 'abc';
  Val(L[I], V, Code);
end;
end.
"""

H1 = """program H1;
uses V1;
begin
  P('abc', 2);
end.
"""


def is_lea_arm(ins, n):
    if n + 2 >= len(ins):
        return None
    lea, p1, p2 = ins[n:n + 3]
    if lea.mnemonic != "lea" or p1.raw != b"\x16" \
            or p2.raw != b"\x57":
        return None
    return lea


def is_elem_load(ins, n):
    if n + 2 >= len(ins):
        return None
    a, b, c = ins[n:n + 3]
    if a.mnemonic != "mov" or len(a.raw) < 2 or a.raw[0] != 0x8B \
            or (a.raw[1] >> 3) & 7 != 7:
        return None
    if b.mnemonic != "mov" \
            or not ((len(b.raw) == 3 and b.raw[:2] == b"\x8a\x43")
                    or (len(b.raw) == 4 and b.raw[:2] == b"\x8a\x83")) \
            or c.mnemonic != "push" or c.raw != b"\x50":
        return None
    return a, b


def is_global_arm(ins, n):
    # mov di, imm; push ds; push di
    if n + 2 >= len(ins):
        return None
    a, b, c = ins[n:n + 3]
    if a.mnemonic != "mov" or len(a.raw) != 3 or a.raw[:1] != b"\xbf" \
            or b.raw != b"\x1e" or c.raw != b"\x57":
        return None
    return a


def scan_shape(ins, shape_at):
    hits = []
    for n, i in enumerate(ins):
        if shape_at is not None:
            first_ok = shape_at(i) == "str_of_char"
        else:
            first_ok = i.mnemonic == "lcall"
        if not first_ok:
            continue
        elem = is_elem_load(ins, n - 3) if n >= 3 else None
        arm0 = is_lea_arm(ins, n - 6) if n >= 6 else None
        arm1 = is_global_arm(ins, n + 1)
        tail = ins[n + 4] if n + 4 < len(ins) else None
        if elem is None or arm0 is None or arm1 is None \
                or tail is None:
            continue
        if shape_at is not None:
            if shape_at(tail) != "val_core":
                continue
        elif tail.mnemonic != "lcall":
            continue
        store = ins[n + 5] if n + 5 < len(ins) else None
        if store is None or store.mnemonic != "mov":
            continue
        hits.append((n, ins[max(0, n - 6):n + 7]))
    return hits


def scan_exe(exe):
    mz = parse_mz(exe)
    bounds = dict(mz.relocation_segment_ranges())
    helpers = None
    sysseg = None
    for seg, end in bounds.items():
        cand = shape_offsets(bytes(mz.image[seg * 16:end * 16]))
        if any(h.name == "val_core" for h in cand.values()):
            helpers = cand
            sysseg = seg
            break
    if helpers is None:
        return []

    def shape_at(i):
        if i.mnemonic != "lcall" or i.far_call is None:
            return None
        hit = helpers.get(i.far_call[1])
        return hit.name if hit is not None else None

    hits = []
    for seg, end in bounds.items():
        if seg == sysseg:
            continue
        ins = list(disassemble(bytes(mz.image[seg * 16:end * 16]),
                               0, set()))
        found = scan_shape(ins, shape_at)
        if found:
            hits.append((seg, found))
    return hits


def show(tag, hits):
    print("%s: %d hit(s)" % (tag, len(hits)))
    for _, window in hits:
        for i in window:
            print("   %04x %-28s %s" % (i.addr, i.raw.hex(" "), i.text))
        print("   --")


def main():
    out = dosbox.compile_all("7.01", {"V1": V1, "V2": V2, "H1": H1},
                             timeout=600)
    rc = 0
    for name in ("V1", "V2"):
        key = name + ".TPU"
        if key not in out:
            print(name, "COMPILE-FAILED")
            print(out.get(name + ".LOG", b"").decode("latin1", "replace"))
            rc = 1
            continue
        for b, block in enumerate(parse_tpu(out[key]).blocks):
            ins = list(disassemble(bytes(block.code), 0, set()))
            show("%s block%d len=%d" % (name, b, len(block.code)),
                 scan_shape(ins, None))
    if "H1.EXE" not in out:
        print("H1 COMPILE-FAILED")
        print(out.get("H1.LOG", b"").decode("latin1", "replace"))
        return 1
    for seg, hits in scan_exe(out["H1.EXE"]):
        show("H1 linked seg %04X" % seg, hits)
    return rc


if __name__ == "__main__":
    sys.exit(main())
