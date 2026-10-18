"""Probe 7.01 byte-array element stores (array-index step).

The 24 remaining byte-destination sites (15 `Random` stores
plus 9 `Read`s into B024C[0..22]) compile to plain absolute
byte stores: TPC folds a constant array index into the
address, so the bytes match a scalar byte store exactly and
only the rendering (`B024C[i]` vs asm) changes.

Compiles `B[i] := Random(N) + C` and `Read(T, B[i])` into a
byte array and proves the stores are `mov [base+i], al`
with absolute offsets.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/arrstore_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

SRC = """program ARR;
var T: Text;
    B: array[0..22] of Byte;
    W: Word;
begin
  Assign(T, 'PLIKI.TPU');
  Reset(T);
  B[3] := Random(8) + 60;
  Read(T, B[5]);
  W := B[3] + B[5];
  WriteLn(W);
  Close(T);
end.
"""

out = dosbox.compile_all("7.01", {"ARR": SRC}, timeout=600)
exe = out.get("ARR.EXE")
if exe is None:
    log = out.get("ARR.LOG", b"").decode("latin1", "replace")
    print("REJECTED", [line.strip() for line in log.splitlines()
                      if "Error" in line][:2] or log[-300:])
    raise SystemExit(1)
mz = parse_mz(exe)
lo, hi = main_segment(mz)
code = bytes(mz.image[lo:hi])
insns = list(disassemble(code, 0, set()))
stores = [(i.addr, i.text) for i in insns
          if i.mnemonic == "mov" and i.raw[:1] == b"\xa2"]
print("byte stores:", stores)
assert len(stores) == 2, stores
import re
addrs = [int(re.search(r"0x([0-9a-f]+)", t).group(1), 16) for _, t in stores]
assert addrs[1] - addrs[0] == 2, addrs
print("ARRSTORE-PROBE-OK")
