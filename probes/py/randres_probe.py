"""F := Random(A) function-result store (TP 7.01).

Game 0D57:P66A7 assigns Random(A0) straight to its Word
function result slot: `push [bp+6] ; call Random ;
mov [bp-2], ax` with no trailing reload (the store IS the
statement). The battery pins that TPC names the destination
`F :=` (not a frame local) and emits no reload after a
result store that is itself the call.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

SOURCE = """program RFRES;
var W: Word;
function F(A: Word): Word; far;
begin
  F := Random(A);
end;
begin
  W := F(100);
end.
"""

def main():
    out = dosbox.compile_all("7.01", {"RFRES": SOURCE}, timeout=600)
    if "RFRES.EXE" not in out:
        print(out.get("RFRES.LOG", b"").decode("latin1", "replace"))
        print("RANDRES-PROBE-FAILED")
        return 1
    mz = parse_mz(out["RFRES.EXE"])
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    started = False
    for ins in insns:
        if not started:
            if ins.mnemonic != "mov":
                continue
            started = True
        print("    %04X %-22s %s" % (ins.addr, ins.raw.hex(" "), ins.text))
        if started and ins.mnemonic == "mov" \
                and "bp - 2], ax" in ins.text:
            break
    print("RANDRES-PROBE-OK")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
