"""Probe BASM named references to TPU relocs (7.01, 7.0).

CRT's init and Break bodies must render from disassembly; if BASM named
operands produce the same TPU relocs Pascal codegen does, the generic
asm renderer reproduces blocks 0-1 with named refs. One unit drives
every site from its init section; the report is the init block's bytes
plus reloc records.

Sites: BA-OFF (mov ax, VW), BA-OFF2 (mov ax, offset VW), BA-SEG (mov ax,
SEG VW), BA-CALL (call Q, near to a Pascal proc), BA-SYS (mov ax,
Seg0040), BA-IMM (mov ax, 0123h: control, no reloc).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/tpubasm_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu

SRC = """unit BAUNIT;
interface
var VW: Word;
procedure Q;
implementation
procedure Q;
begin
end;
begin
  asm
    mov ax, VW
    mov ax, offset VW
    mov ax, SEG VW
    call Q
    mov ax, Seg0040
    mov ax, 0123h
  end;
end.
"""

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, {"BAUNIT": SRC}, timeout=600)
    assert "BAUNIT.TPU" in out, (version,
                                 out.get("BAUNIT.LOG", b"")[-500:])
    t = parse_tpu(out["BAUNIT.TPU"])
    init = t.init_block()
    assert init is not None
    print(version, "code:", init.code.hex(" "))
    for r in init.relocs:
        print(f"  +{r.offset:#x} {r.ref} {r.target} "
              f"rb={r.rblock} ro={r.roffset:#x} u={r.unit_num}")
print("tpubasm: OK")
