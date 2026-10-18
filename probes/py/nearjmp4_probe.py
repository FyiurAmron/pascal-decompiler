"""Probe 7.01 forced-near jump with a literal site constant (step 4).

Two-pass: compile once to learn the site's address, then compile
`db 0E9h` + `dw L - <site+3>` (forward and backward targets) and
verify the displacement and opcode against a plain `jmp L`.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/nearjmp4_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

SRC = """program NJF;
label L1, L0;
var W: Word;
begin
  asm
    jmp L0
  end;
  W := 1;
  L0: W := 2;
  asm
    db 0E9h
    dw L1 - {K1}
  end;
  W := 3;
  L1: W := 4;
  asm
    db 0E9h
    dw L0 - {K2}
  end;
  W := 5;
end.
"""


def build(k1: str, k2: str):
    out = dosbox.compile_all("7.01", {"NJF": SRC.format(K1=k1, K2=k2)})
    if "NJF.EXE" not in out:
        print("FAILED", out.get("NJF.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["NJF.EXE"])
    lo, hi = main_segment(mz)
    return disassemble(bytes(mz.image[lo:hi]), 0, set())


def show(tag, insns):
    print("==", tag)
    for i in insns:
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))


if __name__ == "__main__":
    first = build("0", "0")
    show("pass 1 (K=0)", first)
    # The dw operands sat right after each `db 0E9h`: their site
    # addresses are the following insns' addresses minus the
    # 3-byte jump size.
    dbs = [i for i in first if i.raw[:1] == b"\xe9" and i.addr > 0x18]
    sites = [i.addr for i in dbs]
    print("sites:", [hex(s) for s in sites])
    k1 = f"0{sites[0] + 3:03X}h"
    k2 = f"0{sites[1] + 3:03X}h"
    second = build(k1, k2)
    show(f"pass 2 (K1={k1}, K2={k2})", second)
