"""String-compare if-head with a raw asm tail (BOMBKI 09D7 residue).

The three remaining `call TPDR1C71 + 09D7h` sites are string
compares whose tails defeat the structured converters:

  compound (game 0xF1BE): jne JOIN ; cmp [78h],0 ; jg FAR
           (no terminal jmp; FAR is a mid-structure label)
  F5C2 tails (x2): jne JOIN ; jmp FAR (far goto, span 16246/
           16957 over the Error-124 part limit)

Candidate lowering for all three: keep the compare as the if
condition (TPC emits its own str_eq call against implicit
System) and emit the whole tail as the if's asm body, byte for
byte. This probe measures that lowering on both toolchains:

  ANDASM:  if S = 'POWROT' then asm cmp word ptr [G],0; jg LN; end;
  ANDBLK:  if S = 'POWROT' then begin asm cmp ... jg LN; end; end;
  ANDPLN:  baseline if (S = 'POWROT') and (G > 0) then goto LN;
  DBTIL:   if S = 'WYJSCIE' then asm db 0E9h, 12h, 00h; end;
  DBTILB:  the same under begin/end.

Run: python3 probes/py/streq_if_probe.py [7.0|7.01]
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

HEAD = ["program %s;",
        "var S: string;",
        "var G: Integer;",
        "var F: Text;",
        "label LN;",
        "begin",
        "  Assign(F, 'x');",
        "  Rewrite(F);",
        "  S := 'POWROT';",
        "  G := 3;"]
TAIL = ["  WriteLn(F, 'no');",
        "LN:",
        "  WriteLn(F, 'yes');",
        "end."]

BODIES = {
    "ANDASM": ["  if S = 'POWROT' then asm",
               "    cmp word ptr [G], 0",
               "    jg LN",
               "  end;"],
    "ANDBLK": ["  if S = 'POWROT' then begin asm",
               "    cmp word ptr [G], 0",
               "    jg LN",
               "  end; end;"],
    "ANDPLN": ["  if (S = 'POWROT') and (G > 0) then goto LN;"],
    "DBTIL": ["  if S = 'POWROT' then asm",
              "    db 0E9h, 12h, 00h",
              "  end;"],
    "DBTILB": ["  if S = 'POWROT' then begin asm",
               "    db 0E9h, 12h, 00h",
               "  end; end;"],
}


def main() -> None:
    ver = sys.argv[1] if len(sys.argv) > 1 else "7.01"
    srcs = {name: "\r\n".join([HEAD[0] % name] + HEAD[1:] + body + TAIL)
            + "\r\n"
            for name, body in BODIES.items()}
    out = dosbox.compile_all(ver, srcs, timeout=300)
    for name in srcs:
        print("=" * 12, name, ver)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL",
                  [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        ins = disassemble(seg, 0, set())
        JCC = ("je", "jne", "jg", "jge", "jl", "jle", "ja", "jb", "jae",
               "jbe", "js", "jns")
        for n, insn in enumerate(ins):
            if insn.mnemonic != "lcall" or n + 1 >= len(ins):
                continue
            if ins[n + 1].mnemonic not in JCC:
                continue
            print("  ----")
            for c in ins[max(0, n - 10):n + 8]:
                print("  %04X %-16s %s" % (c.addr, c.raw.hex(" "),
                                           c.text))


if __name__ == "__main__":
    main()
