"""Probe 7.0: how does an or-of-ands over string compares lower?

Context: OTCHLAN B694 compares G0D38/G01B0 as `str_eq ; jne NEXT ;
str_eq ; je BODY ; NEXT: str_eq ; je +3 ; jmp END ; str_eq ; je +3 ;
jmp END ; BODY:` - read as `if ((S = 'a') and (T = 'b')) or ((S = 'c')
and (T = 'd')) then BODY`. Hypothesis: TPC lowers that condition with
the same threading as the numeric or-of-ands (probes OR1-OR4): inside
a disjunct each guard's false edge goes to the next disjunct, the last
guard's true edge to the body; the last disjunct's false edges reach
the end through a far transfer when the body is long.
Cases (globals S, T: string; G: Word):
  SOA1  if ((S = 'a') and (T = 'b')) or ((S = 'c') and (T = 'd')) then G := 1;
  SOA2  same with a body past short range (the far terminal forms)
For each build prints P's instructions.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/strorand_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

COND = "if ((S = 'a') and (T = 'b')) or ((S = 'c') and (T = 'd')) then"
CASES = {
    "SOA1": COND + " G := 1;",
    "SOA2": COND + " begin\n" + "    G := G + 1;\n" * 40 + "  end;",
}

TEMPLATE = """program %s;
var S, T: string; G: Word;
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
    out = dosbox.compile_all("7.0", srcs)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(name, "FAILED:", [l for l in log.splitlines()
                                   if "rror" in l][:1])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frame = seg.find(b"\x55\x89\xe5")
        print(name)
        for i in disassemble(seg[frame:frame + 0x70], frame, set()):
            if i.mnemonic.startswith("j") or i.mnemonic == "lcall":
                print("    %04X %-18s %s" % (i.addr, i.raw.hex(" "), i.text))
