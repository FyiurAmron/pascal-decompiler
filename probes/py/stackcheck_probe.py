"""Probe 7.01 S+ far-procedure prologue codegen (StackCheck step).

Game units call System StackCheck (`xor ax,ax; lcall` to 02CDh)
in every framed prologue; our units hand-emit that pair under
`{$S-}` and link the System blob for it. If TPC with stack
checking on (the default `{$S+}`) generates the identical
prologue itself, the pair can be dropped per procedure and the
directive scoped to procedures the original left unchecked.

Compiles two units - default state vs `{$S-}` - each with one
far procedure mixing asm and Pascal like our spans, and proves
the S+ prologue is exactly `55 89 E5 31 C0 9A` (frame, xor,
far call) while S- skips the check pair.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/stackcheck_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu

BODY = """procedure Q;
begin
  asm
    mov ax, 1
  end;
  W := W + 1;
end;
"""

UNITS = {
    "PUS": ("unit PUS;\ninterface\nvar W: Word;\n"
            "procedure Q; far;\nimplementation\n" + BODY + "end.\n"),
    "PUC": ("unit PUC;\ninterface\nvar W: Word;\n"
            "procedure Q; far;\nimplementation\n{$S-}\n" + BODY
            + "{$S+}\nend.\n"),
}

out = dosbox.compile_all("7.01", UNITS, timeout=600)
for name in ("PUS.TPU", "PUC.TPU"):
    if out.get(name) is None:
        log = out.get(name.replace(".TPU", ".LOG"), b"").decode(
            "latin1", "replace")
        print("REJECTED", name, [line.strip() for line in log.splitlines()
                                 if "Error" in line][:2] or log[-300:])
        raise SystemExit(1)


def prologue(tpu_bytes: bytes) -> bytes:
    unit = parse_tpu(tpu_bytes)
    proc = next(p for p in unit.procs if p.name == "Q")
    entry = unit.entries[proc.entry]
    assert entry.block is not None, "Q has no code block"
    return unit.blocks[entry.block].code[entry.offset:entry.offset + 12]


splus = prologue(out["PUS.TPU"])
sminus = prologue(out["PUC.TPU"])
print("S+ :", splus.hex(" "))
print("S- :", sminus.hex(" "))
assert splus[:3] == b"\x55\x89\xe5", f"S+ frame wrong: {splus.hex(' ')}"
assert splus[3:6] == b"\x31\xc0\x9a", \
    f"S+ check pair wrong: {splus.hex(' ')}"
assert len(splus) >= 8, "S+ prologue truncated"
assert sminus[:3] == b"\x55\x89\xe5", f"S- frame wrong: {sminus.hex(' ')}"
assert sminus[3:5] == b"\xb8\x01", \
    f"S- body does not follow frame: {sminus.hex(' ')}"
print("STACKCHECK-PROBE-OK")
