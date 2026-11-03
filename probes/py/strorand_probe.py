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
  SOA3  mixed guards: ((S = 'a') and (I > 0)) or ((T = 'bb')
        and (J < 0)) (vision_mixedor.md) - asserts the
        game threading (str skip to next disjunct, num
        taken jumps into the shared body).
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

SOA3_COND = ("if ((S = 'a') and (I > 0)) or ((T = 'bb') and "
             "(J < 0)) then begin\n" + "    G := G + 1;\n" * 40 +
             "  end;")
SOA3_TEMPLATE = """program SOA3;
var S, T: string; I, J: Integer; G: Word;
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
    srcs["SOA3"] = SOA3_TEMPLATE % SOA3_COND
    out = dosbox.compile_all("7.0", srcs)
    for name in list(CASES) + ["SOA3"]:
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
        insns = list(disassemble(seg[frame:frame + 0xA0], frame, set()))
        for i in insns:
            if i.mnemonic.startswith("j") or i.mnemonic == "lcall":
                print("    %04X %-18s %s" % (i.addr, i.raw.hex(" "), i.text))
        if name != "SOA3":
            continue
        jumps = [i for i in insns if i.mnemonic.startswith("j")]
        mnems = [(i.mnemonic, i.branch_target) for i in jumps]
        # str1 skip to the next disjunct, num1 taken into
        # the body, str2 taken into its num leg with a
        # transfer over, num2 taken into the body with a
        # transfer over: the game threading.
        assert [i.mnemonic for i in jumps] == ["jne", "jg", "je",
                                              "jmp", "jl", "jmp"], mnems
        jne, jg, je, jmp1, jl, jmp2 = jumps
        cmps = [n for n, i in enumerate(insns)
                if i.mnemonic == "cmp"]
        assert len(cmps) == 2, mnems
        num1 = insns[cmps[0] + 1]
        num2 = insns[cmps[1] + 1]
        assert num1 is jg and num2 is jl, mnems
        str2head = next(i.addr for i in insns
                        if i.addr > jne.addr
                        and i.mnemonic in ("push", "mov", "lea"))
        assert jne.branch_target == str2head, mnems
        assert jg.branch_target == jl.branch_target, mnems
        assert je.branch_target == insns[cmps[1]].addr, mnems
        assert jmp1.branch_target == jmp2.branch_target, mnems
        assert jg.branch_target < jmp1.branch_target, mnems
        print("SOA3: mixed or-of-ands threads like the game")
