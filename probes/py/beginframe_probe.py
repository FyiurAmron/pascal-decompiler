"""Probe 7.01: what TPC wraps around a `begin` procedure holding a raw frame.

Hypothesis: a `begin ... end;` procedure always gets TPC's own frame
(`55 89 E5` at the head, `5D C3` at the tail, plus `sub sp, N` when it
declares locals), so a body that also carries the original raw frame
`push bp ; mov bp, sp ... mov sp, bp ; pop bp` doubles both ends. Cases
(all `{$S-}`, one procedure `P` called from the main block):
  BFRAW   begin asm <raw frame, nothing between> end; end;
  BFNOP   begin asm nop end; end;            (what TPC adds alone)
  BFSTMT  begin G := 1; asm <raw frame> end; end;
  BFLOC   one Integer local, begin asm <raw frame> end; end;
  BFNOHD  begin asm mov sp, bp ; pop bp end; end;  (raw head dropped)
Prints `P` (the first procedure, at offset 0) through its `ret`.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/beginframe_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

FRAME = "      push bp\n      mov bp, sp\n      mov sp, bp\n      pop bp"

CASES = {
    "BFRAW": ("", "    asm\n%s\n    end;" % FRAME),
    "BFNOP": ("", "    asm\n      nop\n    end;"),
    "BFSTM": ("", "    G := 1;\n    asm\n%s\n    end;" % FRAME),
    "BFLOC": ("  var L: Integer;\n", "    asm\n%s\n    end;" % FRAME),
    "BFNHD": ("", "    asm\n      mov sp, bp\n      pop bp\n    end;"),
}

TEMPLATE = """program %s;
{$S-}
var G: Word;
procedure P;
%sbegin
%s
end;
begin
  P;
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, v, b) for n, (v, b) in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    for name, (_, body) in CASES.items():
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip().splitlines()
            print(name, "FAILED:", log[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        insns = disassemble(bytes(mz.image[lo:hi]), 0, set())
        print(name)
        for i in insns:
            print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
            if i.mnemonic in ("ret", "retf"):
                break
