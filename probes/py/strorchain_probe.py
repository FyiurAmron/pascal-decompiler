"""Probe 7.01: how does an `or` chain of string compares lower?

Context: OTCHLAN 095B holds `str_eq ; je BODY ; str_eq ; je BODY ;
str_eq ; jne END ; BODY: ...`, which the chunk renderer nests as
`if S <> 'a' then begin if S <> 'b' then begin if S = 'c' then ...`;
the nested blocks close past BODY and TPC retargets the first two jumps.
Hypothesis: `if (S = 'a') or (S = 'b') or (S = 'c') then BODY` lowers
to exactly the je/je/jne form (each early disjunct jumps straight to the
body, the last one's complement skips it).
Cases (global `S: string`, `G: Word`):
  SOC3  if (S = 'aa') or (S = 'bb') or (S = 'cc') then begin G := 1; end;
  SOC2  if (S = 'aa') or (S = 'bb') then begin G := 1; end;
  SOCN  if (S <> 'aa') or (S = 'bb') then begin G := 1; end;
For each build prints P's instructions.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/strorchain_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "SOC3": "if (S = 'aa') or (S = 'bb') or (S = 'cc') then begin\n"
            "    G := 1;\n  end;",
    "SOC2": "if (S = 'aa') or (S = 'bb') then begin\n    G := 1;\n  end;",
    "SOCN": "if (S <> 'aa') or (S = 'bb') then begin\n    G := 1;\n  end;",
}

TEMPLATE = """program %s;
{$S-}
var S: string; G: Word;
procedure P;
begin
  %s
  G := 2;
end;
begin
  P;
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, body) for n, body in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(name, "FAILED:", log.splitlines()[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frame = seg.find(b"\x55\x89\xe5")
        end = seg.find(b"\x5d\xc3", frame) + 2
        print(name)
        for i in disassemble(seg[frame:end], frame, set()):
            print("    %04X %-18s %s" % (i.addr, i.raw.hex(" "), i.text))
