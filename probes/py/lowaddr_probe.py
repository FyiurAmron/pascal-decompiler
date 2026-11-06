"""Probe TPC 7.01 addressing and placement behind the TPDLOW shared unit.

The game reads low DS tables at I*stride + base (unit-span
arms: `mov di,[I]; shl di,1; add di, 0|2Eh` and the stride-3
`mov si,di; shl; add di,si; add di,5Bh` form, each followed by
`push ds; push di`). TPC emits I*stride + (F - lo*stride + 2)
with no dec (see lowtwin_probe: only lo=1 links), so the
shared unit's 1-based views reproduce those bytes exactly
with the field offset at base + stride - 2, not the base
itself.

Cases: R1 whole-string read of K0000 (must show shl then
`add di, 0` with no dec); R2 char read (must show `[di + 1]`);
R3 stride-3 read (must show `add di, 0x5b`); V const placement
with vars present (must sit at para+2 after 00 00); P packed
vs unpacked vs Byte-tag images (must be identical extents);
N K-view initializer (must compile: acceptance is not the
reason for Bytes-init); A `absolute $0000:$off` (must use an
explicit segment-0 load, proving it cannot spell a DGROUP
view); G cross-unit const read (must be DS-implied, proving
unit data shares DGROUP).

Run: PYTHONPATH=. python3 probes/py/lowaddr_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from tpdecomp import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz
from tpdecomp.unit_reconstruct import low_data_unit_source

data = (ROOT / "corpus" / "OTCHLAN.EXE").read_bytes()
mz0 = parse_mz(data)
ds0 = max(mz0.reloc_targets()) * 16
raw = bytes(mz0.image[ds0 + 2:ds0 + 0xC4])
TABLES = {0: (98, 2), 0x2E: (75, 2), 0x5B: (35, 3)}

U = low_data_unit_source(raw, TABLES, "U")
assert U is not None

R1 = """program R1;
uses U;
var I: Word;
    S: string[1];
begin
  I := 1;
  S := U.Low.K0000[I];
end.
"""
R2 = """program R2;
uses U;
var I: Word;
    C: Char;
begin
  I := 1;
  C := U.Low.K0000[I][1];
end.
"""
R3 = """program R3;
uses U;
var I: Word;
    S: string[2];
begin
  I := 1;
  S := U.Low.K005B[I];
end.
"""
V = """program V;
var A: array[1..10] of Byte;
const C: array[0..3] of Byte = (9,8,7,6);
begin
  A[1] := C[0];
end.
"""
P = """program P;
type TPack = packed record case Integer of
       0: (Bytes: array[0..9] of Byte);
       1: (K: array[1..4] of string[1]);
     end;
     TUnpk = record case Integer of
       0: (Bytes: array[0..9] of Byte);
       1: (K: array[1..4] of string[1]);
     end;
     TBytg = packed record case Byte of
       0: (Bytes: array[0..9] of Byte);
       1: (K: array[1..4] of string[1]);
     end;
const CP: TPack = (Bytes: (1,2,3,4,5,6,7,8,9,10));
      CU: TUnpk = (Bytes: (1,2,3,4,5,6,7,8,9,10));
      CT: TBytg = (Bytes: (1,2,3,4,5,6,7,8,9,10));
var S: string[4];
begin
  S := CP.K[4];
  S := CU.K[4];
  S := CT.K[4];
end.
"""
N = """program N;
type TLow = packed record case Integer of
       0: (Bytes: array[0..7] of Byte);
       1: (K: array[1..4] of string[1]);
     end;
const Low: TLow = (K: ('a','b','c','d'));
var S: string[4];
begin
  S := Low.K[4];
end.
"""
A = """program A;
const C: array[0..3] of Byte = (9,8,7,6);
var V: Byte absolute $0000:$0004;
    B: Byte;
begin
  B := V;
end.
"""
UG = """unit UG;
interface
var W: Word;
const C: Byte = 5;
implementation
end.
"""
G = """program G;
uses UG;
var B: Byte;
begin
  B := UG.C;
end.
"""

FAILED = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name, detail)
    if not cond:
        FAILED.append(name)


def code(exe):
    mz = parse_mz(exe)
    return mz, [i for i in disassemble(bytes(mz.image), 0, set())
                if i.addr >= mz.cs * 16]


def arm_text(insns, start, count):
    return [i.text for i in insns[start:start + count]]


def main():
    srcs = {"U": U, "R1": R1, "R2": R2, "R3": R3, "V": V,
            "P": P, "N": N, "A": A, "UG": UG, "G": G}
    out = dosbox.compile_all("7.01", srcs, timeout=600)
    for n in srcs:
        if f"{n}.EXE" not in out and f"{n}.TPU" not in out:
            log = out.get(f"{n}.LOG", b"").decode("latin1", "replace")
            check(n + " compiles", False, log[-200:])

    mz, insns = code(out["R1.EXE"])
    texts = [i.text for i in insns]
    k = texts.index("shl di, 1")
    check("R1 shl directly follows index load, no dec",
          texts[k - 1].startswith("mov di, word ptr") and
          "dec" not in texts[k - 1], texts[k - 1])
    check("R1 emits add di, 0 like the game K0000 arms",
          texts[k + 1] == "add di, 0", texts[k + 1])
    check("R1 pushes ds:di like the game arms",
          arm_text(insns, k + 2, 2) == ["push ds", "push di"])

    _, insns = code(out["R2.EXE"])
    texts = [i.text for i in insns]
    check("R2 char read is [di + 1]",
          "mov al, byte ptr [di + 1]" in texts)

    _, insns = code(out["R3.EXE"])
    texts = [i.text for i in insns]
    k = texts.index("shl di, 1")
    check("R3 stride-3 uses mov si,di + add di,si",
          texts[k - 1] == "mov si, di" and texts[k + 1] == "add di, si")
    check("R3 emits add di, 0x5b like the game K005B arms",
          texts[k + 2] == "add di, 0x5b", texts[k + 2])

    mz = parse_mz(out["V.EXE"])
    img = bytes(mz.image)
    at = img.find(bytes([9, 8, 7, 6]))
    check("V const lands at para+2 even with vars present",
          at % 16 == 2 and img[at - 2:at] == b"\0\0",
          "offset %s prefix %s" % (hex(at), img[at - 2:at].hex(" ")))

    mz = parse_mz(out["P.EXE"])
    img = bytes(mz.image)
    probe = bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
    hits = []
    at = 0
    while True:
        at = img.find(probe, at)
        if at < 0:
            break
        hits.append(at)
        at += 1
    check("P packed/unpacked/byte-tag images are identical extents",
          len(hits) == 3 and hits[1] - hits[0] == 10
          and hits[2] - hits[1] == 10, str([hex(h) for h in hits]))

    check("N K-view initializer compiles", "N.EXE" in out)

    _, insns = code(out["A.EXE"])
    texts = [i.text for i in insns]
    check("A absolute $0000:$off loads segment 0 explicitly",
          "mov al, byte ptr es:[4]" in texts,
          next((t for t in texts if "es:[4]" in t), ""))

    _, insns = code(out["G.EXE"])
    raws = [i.raw for i in insns]
    check("G cross-unit const read is DS-implied",
          b"\xa0\x02\x00" in raws,
          "mov al,[2] with no segment override")

    if FAILED:
        print("FAILED:", FAILED)
        raise SystemExit(1)
    print("OK all low-addressing cases")


main()
