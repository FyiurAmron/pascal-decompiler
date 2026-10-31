"""Char-element str_eq operands (vision_streqcharelem.md).

C6 is the pinned source: it reproduces the full 155-byte
P6877 body with only the three linked-call fixups differing.
The trail: C1/C4 had the copy order and bound-temp wrong
(C4's T1 sits 2 low); C5 dropped the N var but kept Inc;
C6 spells `Count := Count + 1`. C2 isolates the compare
(param index, no loop), C3 reverses it (parked-first helper
variant). H1 links C4 into a program so the helpers identify
by fingerprint. A hit is the element load plus str_of_char
threaded into str_eq with the second arm split after the
call, then a bare je/jne - the P6877 game shape.

Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/charelem_probe.py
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

C1 = """unit C1;
interface
function P6877(A0: string; A1: string): Word;
implementation
function P6877(A0: string; A1: string): Word;
var
  Count, I, N: Word;
begin
  Count := 0;
  N := Length(A0);
  for I := 1 to N do
    if A0[I] = A1 then Inc(Count);
  P6877 := Count;
end;
end.
"""

C2 = """unit C2;
interface
function Q(A0: string; A1: string; I: Word): Word;
implementation
function Q(A0: string; A1: string; I: Word): Word;
begin
  Q := 0;
  if A0[I] = A1 then Q := 1;
end;
end.
"""

C3 = """unit C3;
interface
function Q(A0: string; A1: string; I: Word): Word;
implementation
function Q(A0: string; A1: string; I: Word): Word;
begin
  Q := 0;
  if A1 = A0[I] then Q := 1;
end;
end.
"""

H1 = """program H1;
uses C4;
var W: Word;
begin
  W := P6877('abc', 'b');
end.
"""

C4 = """unit C4;
interface
function P6877(A0: string; A1: string): Word;
implementation
function P6877(A0: string; A1: string): Word;
var
  I, Count, N: Word;
begin
  Count := 0;
  N := Length(A1);
  for I := 1 to N do
    if A1[I] = A0 then Inc(Count);
  P6877 := Count;
end;
end.
"""

C5 = """unit C5;
interface
function P6877(A0: string; A1: string): Word;
implementation
function P6877(A0: string; A1: string): Word;
var
  I, Count: Word;
begin
  Count := 0;
  for I := 1 to Length(A1) do
    if A1[I] = A0 then Inc(Count);
  P6877 := Count;
end;
end.
"""

C6 = """unit C6;
interface
function P6877(A0: string; A1: string): Word;
implementation
function P6877(A0: string; A1: string): Word;
var
  I, Count: Word;
begin
  Count := 0;
  for I := 1 to Length(A1) do
    if A1[I] = A0 then Count := Count + 1;
  P6877 := Count;
end;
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
    # mov di, counter; mov al, [bp+di-base]; push ax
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


def scan_tpu(code):
    ins = list(disassemble(bytes(code), 0, set()))
    hits = []
    for n, i in enumerate(ins):
        if i.mnemonic != "lcall":
            continue
        elem = is_elem_load(ins, n - 3) if n >= 3 else None
        arm0 = is_lea_arm(ins, n - 6) if n >= 6 else None
        arm1 = is_lea_arm(ins, n + 1)
        tail = ins[n + 4] if n + 4 < len(ins) else None
        if elem is None or arm0 is None or arm1 is None \
                or tail is None or tail.mnemonic != "lcall":
            continue
        jump = ins[n + 5] if n + 5 < len(ins) else None
        if jump is None or jump.mnemonic not in ("je", "jne"):
            continue
        hits.append((n, ins[max(0, n - 6):n + 6]))
    return hits


def scan_exe(exe):
    mz = parse_mz(exe)
    bounds = dict(mz.relocation_segment_ranges())
    helpers = None
    sysseg = None
    for seg, end in bounds.items():
        cand = shape_offsets(bytes(mz.image[seg * 16:end * 16]))
        if any(h.name == "str_eq" for h in cand.values()):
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

    def scan_seg(code):
        ins = list(disassemble(bytes(code), 0, set()))
        found = []
        for n, i in enumerate(ins):
            if shape_at(i) != "str_of_char":
                continue
            arm1 = is_lea_arm(ins, n + 1)
            tail = ins[n + 4] if n + 4 < len(ins) else None
            jump = ins[n + 5] if n + 5 < len(ins) else None
            if arm1 is None or shape_at(tail) != "str_eq" \
                    or jump is None \
                    or jump.mnemonic not in ("je", "jne"):
                continue
            found.append((n, ins[max(0, n - 6):n + 6]))
        return found

    hits = []
    for seg, end in bounds.items():
        if seg == sysseg:
            continue
        hits.append((seg, scan_seg(mz.image[seg * 16:end * 16])))
    return hits


def show(tag, hits):
    print("%s: %d hit(s)" % (tag, len(hits)))
    for _, window in hits:
        for i in window:
            print("   %04x %-28s %s" % (i.addr, i.raw.hex(" "), i.text))
        print("   --")


def main():
    out = dosbox.compile_all("7.01", {"C1": C1, "C2": C2, "C3": C3,
                                      "C4": C4, "C5": C5, "C6": C6,
                                      "H1": H1}, timeout=600)
    rc = 0
    for name in ("C1", "C2", "C3", "C4", "C5", "C6"):
        key = name + ".TPU"
        if key not in out:
            print(name, "COMPILE-FAILED")
            print(out.get(name + ".LOG", b"").decode("latin1", "replace"))
            rc = 1
            continue
        for b, block in enumerate(parse_tpu(out[key]).blocks):
            show("%s block%d len=%d" % (name, b, len(block.code)),
                 scan_tpu(block.code))
    if "H1.EXE" not in out:
        print("H1 COMPILE-FAILED")
        print(out.get("H1.LOG", b"").decode("latin1", "replace"))
        return 1
    for seg, hits in scan_exe(out["H1.EXE"]):
        show("H1 linked seg %04X" % seg, hits)
    return rc


if __name__ == "__main__":
    sys.exit(main())
