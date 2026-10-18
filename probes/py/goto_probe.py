"""Probe 7.01 `if S = 'lit' then goto End` lowering (goto support).

BOMBKI's command dispatch ends in 29 sites of the shape

    <str_eq setup: mov di,var; push ds; push di;
     mov di,lit;  push cs; push di;
     call far str_eq>
    jne JOIN        (short, over the jmp)
    jmp END         (near, to the body end F5C2)
    JOIN:

which is `if G0564 = 'WYJSCIE' then goto WYJSCIE` where
WYJSCIE labels the body end. The body tail itself ends in a
short `je END` out of an `asm` block (the main loop exit)
plus a near backward `jmp` to an asm-local label, so the
probe replicates all four properties:

  1. the goto header's exact bytes (jne short over a near jmp),
  2. a Pascal label immediately before `end.` is legal and the
     goto's jmp lands on the epilogue with the exact E9 form,
  3. a short `je PASCAL_LABEL` crossing the asm-block boundary
     stays `74 xx` (LP2 proved the cross-block jump; this adds
     the label-at-body-end position),
  4. the near backward `jmp @LOCAL` inside the block is
     untouched by the Pascal label sharing the same address.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/goto_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

PADS = "\n".join(f"  W := W + {100 + i};" for i in range(60))
GOTOP = f"""program GOTOP;
var
  S: string;
  W: Word;
label
  FIN;
begin
  S := 'x';
  if S = 'WYJSCIE' then goto FIN;
  if S = 'WYJSC0I' then goto FIN;
  W := W + 1;
{PADS}
  asm
    xor ax, ax
    mov W, ax
    cmp W, $0C1
    je FIN
    jmp @LOOP
@LOOP:
  end;
FIN:
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"GOTOP": GOTOP})
    if "GOTOP.EXE" not in out:
        print("FAILED", out.get("GOTOP.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["GOTOP.EXE"])
    lo, hi = main_segment(mz)
    started = False
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        if not started:
            if i.raw[:1] == b"\xbf" and not i.reloc:
                started = True
            else:
                continue
        print("  %04X %-24s %s" % (i.addr, i.raw.hex(" "), i.text))
        if i.addr > 0x2A0:
            break
