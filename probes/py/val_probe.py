"""Val(S, V, Code) lowering (TP 7.0/7.01).

The game calls an unnamed System helper with a string source and a
word destination, then stores the returned AX (or DX:AX) into a
value variable. Hypothesis: TPC lowers `Val(S, V, Code)` as

    <source string ptr> ; <Code ptr> ; call Val core ;
    <store value>

The core parses the number, returns it in dx:ax, and stores the
1-based error position (0 when clean) through the Code pointer.
The probe compiles Val for Integer, Word, Byte and LongInt values
with local and global Code, and pins the core's first 16 bytes and
each argument/store shape.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/val_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

SRC = """program VP;
var S: string; G: string[20];
    VI: Integer; VW: Word; VB: Byte; VL: LongInt; C: Integer;
procedure P;
var L: Integer; LC: Word; LS: string[20];
begin
  Val(S, VI, C);
  Val(S, VW, LC);
  Val(G, VB, C);
  Val(S, VL, C);
  Val(LS, L, C);
  Val('12', VW, C);
end;
begin
  P;
end.
"""

CORE = bytes.fromhex("558becc47e0a268a0d32ed47e3092680")


def main() -> int:
    for version in ("7.0", "7.01"):
        out = dosbox.compile_all(version, {"VP": SRC})
        exe = out.get("VP.EXE")
        if exe is None:
            print("FAILED", version,
                  out.get("VP.LOG", b"").decode("latin1", "replace"))
            return 1
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        code = bytes(mz.image[lo:hi])
        insns = list(disassemble(code, 0, {o for s, o in mz.relocs
                                           if s == lo // 16}))
        print("===", version)
        for i in insns:
            if i.mnemonic == "lcall" and i.far_call is not None:
                seg, off = i.far_call
                print(hex(seg), hex(off),
                      bytes(mz.image[seg * 16 + off:
                                     seg * 16 + off + 16]).hex())
        cores = [i for i in insns if i.mnemonic == "lcall"
                 and i.far_call is not None
                 and bytes(mz.image[i.far_call[0] * 16 + i.far_call[1]:
                                  i.far_call[0] * 16 + i.far_call[1]
                                  + 16]) == CORE]
        assert len(cores) == 6, (version, len(cores))
        for n, ins in enumerate(insns):
            if ins not in cores:
                continue
            print("---", version, "call", hex(ins.far_call[1]))
            for x in insns[max(0, n - 7):n + 4]:
                print(f"    {x.addr:04X} {x.raw.hex(' '):<24} {x.text}")
    print("VAL-PROBE-OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
