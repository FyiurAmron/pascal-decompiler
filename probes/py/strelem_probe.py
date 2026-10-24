"""Probe 7.0: spellings of string element accesses that keep byte cell code.

Context: OTCHLAN packs short strings (ds:00DCh and 0142h, string[101];
0C38h and 0D38h, string) whose length byte and characters the code also
reads and writes as bytes (`mov byte ptr [0DCh], 0`, `cmp byte ptr
[143h], 6Bh`, `mov al, [0D39h] ; push ax ; call UpCase ; mov [0D39h],
al`). Declaring the strings as strings needs element spellings that
compile to those byte forms. Cases (global `S: string[101]`, `B: Byte`):
  SE1  S := '';                       (expect mov byte ptr [S], 0)
  SE2  Byte(S[0]) := 0;
  SE3  if Byte(S[1]) = 107 then B := 1;   (expect cmp byte ptr [S+1], 6Bh)
  SE4  if S[1] = 'k' then B := 1;
  SE5  if Length(S) > 0 then B := 1;
  SE6  if Byte(S[0]) > 0 then B := 1;
  SE7  S[1] := UpCase(S[1]);
  SE8  B := Byte(S[1]);
  SE9  ShortInt(S[1]) := 0;               (variable typecast as a target)
  SE10 if ShortInt(S[1]) > 5 then B := 1; (signed compare through a cast)
  SE11 ShortInt(S[1]) := ShortInt(S[1]) + 1;
  SE12 if Byte(S[0]) = 0 then B := 1;
For each prints the main block's instructions.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/strelem_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "SE1": "S := '';",
    "SE2": "Byte(S[0]) := 0;",
    "SE3": "if Byte(S[1]) = 107 then B := 1;",
    "SE4": "if S[1] = 'k' then B := 1;",
    "SE5": "if Length(S) > 0 then B := 1;",
    "SE6": "if Byte(S[0]) > 0 then B := 1;",
    "SE7": "S[1] := UpCase(S[1]);",
    "SE8": "B := Byte(S[1]);",
    "SE9": "ShortInt(S[1]) := 0;",
    "SE10": "if ShortInt(S[1]) > 5 then B := 1;",
    "SE11": "ShortInt(S[1]) := ShortInt(S[1]) + 1;",
    "SE12": "if Byte(S[0]) = 0 then B := 1;",
}

TEMPLATE = """program %s;
var S: string[101]; B: Byte;
begin
  %s
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, body) for n, body in CASES.items()}
    out = dosbox.compile_all("7.0", srcs)
    for name, body in CASES.items():
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(name, "FAILED:", [l for l in log.splitlines()
                                   if "rror" in l][:1])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        code = disassemble(seg[mz.ip:mz.ip + 48], mz.ip, set())
        # skip the System init call and the frame
        body_ins = [i for i in code[3:] if i.mnemonic not in ("lcall",)
                    or i.addr > mz.ip + 12]
        text = " ; ".join(i.text for i in code[4:])
        print("%s %-34s %s" % (name, body, text[:150]))
