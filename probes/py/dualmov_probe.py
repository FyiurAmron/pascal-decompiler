"""Probe TPC's reg-reg encoding preference (dual modrm direction).

129D span 44A6 carries `8B C8` (mov cx,ax) and `2B C1` (sub ax,cx)
where TPC writes `89 C1` / `29 C8`, breaking byte-identity. DU
compiles each order of mov/add/sub/xor/or with two registers and
reports TPC's chosen opcode, pinning which raw forms survive BASM
and which must stay db data. The `mov di, ax` pair covers the
`mov di, ax` 8B F8 sites in OTCHLAN's computed indices: TPC
assembles them as 89 C7, so BASM cannot spell those bytes.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/dualmov_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

DU = """unit DU;
interface
procedure P; far;
implementation
var W: Word;
procedure P;
begin
  asm
    mov cx, ax
    mov ax, cx
    mov bx, dx
    mov dx, bx
    mov si, ax
    mov di, ax
    mov ax, di
    sub ax, cx
    sub cx, ax
    add ax, dx
    add dx, ax
    xor dx, dx
    xor ax, ax
    or al, al
    adc dx, bx
    sbb dx, bx
  end;
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"DU": DU})
    if "DU.TPU" not in out:
        print("FAILED", out.get("DU.LOG", b"").decode("latin1"))
    else:
        for block in parse_tpu(out["DU.TPU"]).blocks:
            code = block.code.hex(" ")
            print("DU block", len(block.code), code)
