"""Fold probe: does TPC fold `L[J + 23]` into the base add (vision_lowtwoarr)?

The K002E game arms read `shl; add di, 0x2E` with no pre-add.
If TPC folds a constant index offset past the stride scaling,
`S := L[J + 23]` (1-based string[1] array at offset 0) emits
exactly those bytes and the middle view is an offset read,
not a third table. The addadj record (`T[I + C]` -> pre-add
adjust) predicts no fold: `add di, 23` before the shift.
Asserts the game arm shape for global and local indexes.

Run: PYTHONPATH=. python3 probes/py/lowfold_probe.py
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
raw = bytes(mz0.image[ds0 + 2:ds0 + 0x88])
TABLES = {0: (68, 2), 0x5B: (15, 3)}

U = low_data_unit_source(raw, TABLES, "U")
assert U is not None
assert "K0000: array[1..67] of string[1]" in U
assert "K005B: array[1..14] of string[2]" in U

G = """program G;
uses U;
var J: Word;
    S: string[1];
begin
  J := 1;
  S := U.Low.K0000[J + 23];
end.
"""
L = """program L;
uses U;
var S: string[1];
procedure P;
var J: Word;
begin
  J := 1;
  S := U.Low.K0000[J + 23];
end;
begin
  P;
end.
"""
FAILED = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name, detail)
    if not cond:
        FAILED.append(name)


def arm(exe):
    mz = parse_mz(exe)
    insns = [i for i in disassemble(bytes(mz.image), 0, set())
             if i.addr >= mz.cs * 16]
    texts = [i.text for i in insns]
    k = texts.index("shl di, 1")
    j = texts.index("push di", k)
    pre = texts[max(0, k - 2):k]
    return pre, texts[k:j + 1]


def main():
    out = dosbox.compile_all("7.01", {"U": U, "G": G, "L": L},
                             timeout=600)
    for n in ("U", "G", "L"):
        if f"{n}.EXE" not in out and f"{n}.TPU" not in out:
            log = out.get(f"{n}.LOG", b"").decode("latin1", "replace")
            check(n + " compiles", False, log[-200:])
    for n in ("G", "L"):
        if f"{n}.EXE" not in out:
            continue
        pre, win = arm(out[f"{n}.EXE"])
        check(n + " offset folds into base add (no pre-add)",
              win == ["shl di, 1", "add di, 0x2e", "push ds", "push di"],
              "%s | %s" % (pre, win))
    if FAILED:
        print("FAILED:", FAILED)
        raise SystemExit(1)
    print("OK offset index folds to the K002E arm")


main()
