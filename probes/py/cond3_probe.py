"""Probe 7.01 far string-then lowering (control-flow step 4).

The game shows two far string-then shapes: near-jump
(`0F85`) for `=` and je-over-jmp for `<>`. COND3 compiles one
big-body `if S = ...` and one `if S <> ...` to prove TPC
reproduces exactly these (a re-encoded jump would be byte-wrong
where the bundle gate cannot see it: no fixups involved).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/cond3_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

PADS = "\n".join(f"  W := W + {100 + i};" for i in range(40))
COND3 = f"""program COND3;
var
  S: string;
  W: Word;
begin
  S := 'x';
  if S = 'akwa' then begin
{PADS}
  end;
  if S <> 'akwa' then begin
{PADS}
  end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"COND3": COND3})
    if "COND3.EXE" not in out:
        print("FAILED", out.get("COND3.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["COND3.EXE"])
    lo, hi = main_segment(mz)
    started = False
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        if not started:
            if i.raw[:1] == b"\xbf" and not i.reloc:
                started = True
            else:
                continue
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
        if i.addr > 0x220:
            break
