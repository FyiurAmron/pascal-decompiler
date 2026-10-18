"""Probe 7.01 implicit-far rule for interface procedures (far-directive step).

Guest spans carry explicit `far` everywhere; the originals do
not. Turbo Pascal compiles interface-declared procedures far
implicitly - if so, the interface `far` is redundant (same
bytes) while implementation-only procedures still need it
spelled out (near `ret` C3 vs far `retf` CB).

Compiles one unit with Q (interface, no directive), R
(private, no directive) and S (private, explicit far) and
proves Q and S end `5D CB` while R ends `C3`.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/far_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu

SRC = """unit PUF;
interface
var W: Word;
procedure Q;
implementation
procedure Q;
begin
  W := W + 1;
end;
procedure R;
begin
  W := W + 2;
end;
procedure S; far;
begin
  W := W + 3;
end;
end.
"""

out = dosbox.compile_all("7.01", {"PUF": SRC}, timeout=600)
if out.get("PUF.TPU") is None:
    log = out.get("PUF.LOG", b"").decode("latin1", "replace")
    print("REJECTED", [line.strip() for line in log.splitlines()
                       if "Error" in line][:2] or log[-300:])
    raise SystemExit(1)

unit = parse_tpu(out["PUF.TPU"])
by_entry = {}
for proc in unit.procs:
    entry = unit.entries[proc.entry]
    assert entry.block is not None, proc.name
    by_entry[proc.name] = (entry.block, entry.offset)
print("entries:", by_entry)

codes = {}
for name, (block, offset) in by_entry.items():
    code = unit.blocks[block].code
    following = [off for (b, off) in by_entry.values()
                 if b == block and off > offset]
    end = min(following) if following else len(code)
    codes[name] = code[offset:end]
for name, code in codes.items():
    print(name, code[:3].hex(" "), "...", code[-2:].hex(" "))
assert codes["Q"][:3] == b"\x55\x89\xe5", "Q frame"
assert codes["Q"][-2:] == b"\x5d\xcb", \
    f"Q must be far without the directive: {codes['Q'][-2:].hex(' ')}"
assert codes["R"][-1:] == b"\xc3", \
    f"private without far must be near: {codes['R'][-2:].hex(' ')}"
assert codes["S"][-2:] == b"\x5d\xcb", \
    f"private explicit far must be far: {codes['S'][-2:].hex(' ')}"
print("FAR-PROBE-OK")
