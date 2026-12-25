"""Fold probe: does TPC fold `L[J + 23]` into the base add (vision_lowtwoarr)?

The K002E game arms read `shl; add di, 0x2E` with no pre-add.
If TPC folds a constant index offset past the stride scaling,
`S := L[J + 23]` (1-based string[1] array at offset 0) emits
exactly those bytes and the middle view is an offset read,
not a third table. The addadj record (`T[I + C]` -> pre-add
adjust) predicts no fold: `add di, 23` before the shift.
TPC 7.01 adds 23 in AX before scaling in G and L. GD and LD
read the second table directly and test the folded displacement.

Run: PYTHONPATH=. python3 probes/py/lowfold_probe.py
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
raw = bytes(mz0.image[ds0 + 2:ds0 + 0x88])
TABLES = {0: (68, 2), 0x2E: (45, 2), 0x5B: (15, 3)}

U = low_data_unit_source(raw, TABLES, "U")
assert U is not None
assert "K0002: array[1..67] of string[1]" in U
assert "K005E: array[1..14] of string[2]" in U

G = """program G;
uses U;
var J: Word;
    S: string[1];
begin
  J := 1;
  S := U.Low.K0002[J + 23];
end.
"""
L = """program L;
uses U;
var S: string[1];
procedure P;
var J: Word;
begin
  J := 1;
  S := U.Low.K0002[J + 23];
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
    cases = {"G": G, "L": L}
    direct = {n + "D": src.replace(f"program {n};", f"program {n}D;")
              .replace("K0002[J + 23]", "K0030[J]") for n, src in cases.items()}
    sources = {"U": U, **cases, **direct}
    out = emu.compile_all("7.01", sources, timeout=60)
    for n in sources:
        if f"{n}.EXE" not in out and f"{n}.TPU" not in out:
            log = out.get(f"{n}.LOG", b"").decode("latin1", "replace")
            check(n + " compiles", False, log[-200:])
    for n in (*cases, *direct):
        if f"{n}.EXE" not in out:
            continue
        pre, win = arm(out[f"{n}.EXE"])
        if n in direct:
            check(n + " direct second table",
                  win == ["shl di, 1", "add di, 0x2e", "push ds", "push di"],
                  "%s | %s" % (pre, win))
        else:
            check(n + " offset added before scaling",
                  pre == ["add ax, 0x17", "mov di, ax"]
                  and win == ["shl di, 1", "add di, 0", "push ds", "push di"],
                  "%s | %s" % (pre, win))
    if FAILED:
        print("FAILED:", FAILED)
        raise SystemExit(1)
    print("OK only the direct reads emitted the 002Eh displacement")


main()
