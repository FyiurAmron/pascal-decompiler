"""Probe 7.01 parameter-compare condition lowerings for every idiom.

PARREL compiles Word/Integer/Char/Boolean param ifs: `A > 10`
(Word) skips with jbe, `I <= 10` (Integer) with jg, `C = 'x'`
(Char) with jne, and `B then` (Boolean) with je over a
`cmp byte [bp+6], 0` test.

PARREL2 adds Char/Byte relationals and Boolean negation:
`C > 'm'` skips with jbe, `B <= 5` with ja, `not Bo` with jne,
`C <> 'x'` with je.

PARREL3 pins negative immediates and wide forms: `I = -2`
takes the imm8 form (capstone spells the text `-2`),
`I <= -200` the imm16 form (text `0xff38`, raw unsigned),
`I > -30` imm8 (`-0x1e`), `W = 500` imm16. All Integer
relationals skip signed, all Word relationals unsigned.

PARGOTO pins `if A0 <> N then goto L` over a Byte param:
the skip jumps exactly past the transfer (je-over), and
the transfer is EB iff its displacement fits a byte,
E9 past it (near label vs far label past padding). The
checker asserts both threadings, not just prints them.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/parrel_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.tpu import parse_tpu

CANDS = {
    "PARREL": """unit PARREL;
interface
procedure P(A: Word; I: Integer; C: Char; B: Boolean);
implementation
procedure P(A: Word; I: Integer; C: Char; B: Boolean);
begin
  if A > 10 then WriteLn('a');
  if I <= 10 then WriteLn('b');
  if C = 'x' then WriteLn('c');
  if B then WriteLn('d');
end;
end.
""",
    "PARREL2": """unit PARREL2;
interface
procedure P(C: Char; B: Byte; Bo: Boolean);
implementation
procedure P(C: Char; B: Byte; Bo: Boolean);
begin
  if C > 'm' then WriteLn('a');
  if B <= 5 then WriteLn('b');
  if not Bo then WriteLn('c');
  if C <> 'x' then WriteLn('d');
end;
end.
""",
    "PARREL3": """unit PARREL3;
interface
procedure P(I: Integer; W: Word);
implementation
procedure P(I: Integer; W: Word);
begin
  if I = -2 then WriteLn('a');
  if I <= -200 then WriteLn('b');
  if I > -30 then WriteLn('c');
  if W = 500 then WriteLn('d');
end;
end.
""",
    "PARGOTO": """unit PARGOTO;
interface
procedure P(A0: Byte; S: string);
implementation
procedure P(A0: Byte; S: string);
label Near, Far;
var K: Word;
begin
  K := 1;
  if A0 <> 1 then goto Far;
  if A0 <> 2 then goto Near;
  K := 2;
Near: K := 3;
  WriteLn('pad-01'); WriteLn('pad-02'); WriteLn('pad-03');
  WriteLn('pad-04'); WriteLn('pad-05'); WriteLn('pad-06');
  WriteLn('pad-07'); WriteLn('pad-08'); WriteLn('pad-09');
  WriteLn('pad-10'); WriteLn('pad-11'); WriteLn('pad-12');
Far: K := 4;
end;
end.
""",
}


def check_pargoto(blob):
    """Assert the near/far param-goto threadings, print them."""
    tpu = parse_tpu(blob)
    seen = {"near": False, "far": False}
    for block in tpu.blocks:
        ins = list(disassemble(block.code, 0, set()))
        for n, i in enumerate(ins):
            if i.mnemonic != "cmp" or "[bp" not in i.text \
                    or n + 2 >= len(ins):
                continue
            jcc, jmp = ins[n + 1], ins[n + 2]
            if jcc.mnemonic != "je" or len(jcc.raw) != 2 \
                    or jmp.mnemonic != "jmp" \
                    or jmp.branch_target is None:
                continue
            assert jcc.branch_target == jmp.end, \
                "skip must land past the transfer: %s %s" % (
                    jcc.text, jmp.text)
            disp = jmp.branch_target - jmp.end
            print("  %-24s %-24s disp=%d" % (
                jcc.text, jmp.text, disp))
            if jmp.raw[:1] == b"\xeb":
                assert abs(disp) <= 127, "EB past a byte"
                seen["near"] = True
            elif jmp.raw[:1] == b"\xe9":
                assert abs(disp) > 127, "E9 inside a byte"
                seen["far"] = True
            else:
                raise AssertionError(
                    "transfer is %s" % jmp.raw.hex(" "))
    assert seen == {"near": True, "far": True}, seen
    print("PARGOTO holds: je-over plus EB-near and E9-far")

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".TPU" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        if name == "PARGOTO":
            check_pargoto(out[name + ".TPU"])
            continue
        tpu = parse_tpu(out[name + ".TPU"])
        for block in tpu.blocks:
            for i in disassemble(block.code, 0, set()):
                if "bp" in i.text or i.mnemonic in (
                        "je", "jne", "ja", "jbe", "jb", "jae",
                        "jg", "jge", "jl", "jle", "cmp"):
                    print("  %04X %-16s %s"
                          % (i.addr, i.raw.hex(" "), i.text))
