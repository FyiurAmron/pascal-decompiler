"""Probe 7.01: a frame-local byte-counter `for` with a byte limit.

Context: OTCHLAN 0D57:P5A97 opens its head loop with
`mov al, [bp-0x200] ; mov [bp-0x305], al ; mov al, 1 ;
cmp al, [bp-0x305] ; ja END ; mov [bp-0x204], al ; jmp T ;
L: inc byte [bp-0x204] ; T: ... ; mov al, [bp-0x204] ;
cmp al, [bp-0x305] ; jne L`. Hypothesis: this is
`for I := 1 to Length(A0) do` with Byte counter and Byte
limit, the byte-wide twin of the word skeleton the unit
`for_local` row banks (probes FLA/FLI/FLG/FLD/FLF in
probes/py/forlocal_probe.py).
Cases (S: value string parameter, G: string global,
B: Byte global, all counters frame-local Bytes):
  FBB  for I := 1 to B do G := G + S;          (byte var limit)
  FBL  for I := 1 to Length(S) do G := G + S;  (length limit)
  FBD  for I := Length(S) downto 1 do G := G + S;
  FBC  for I := 1 to 5 do G := G + S;          (const limit)
  FBW  control: Word counter, byte limit
    `for W := 1 to B do G := G + S;`
For each build prints P's frame size and `lea di, [bp-N]` depths.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/forbyte_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "FBB": ("Byte", "  for I := 1 to B do G := G + S;"),
    "FBL": ("Byte", "  for I := 1 to Length(S) do G := G + S;"),
    "FBD": ("Byte", "  for I := Length(S) downto 1 do G := G + S;"),
    "FBC": ("Byte", "  for I := 1 to 5 do G := G + S;"),
    "FBW": ("Word", "  for W := 1 to B do G := G + S;"),
}

TEMPLATE = """program %s;
var G: string;
    B: Byte;
procedure P(S: string); far;
var I: Byte;
    W: Word;
begin
%s
end;
begin
  P('ab');
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, body) for n, (_, body) in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frame = seg.find(b"\x55\x89\xe5")
        end = seg.find(b"\xca", frame) + 3
        print(name)
        for i in disassemble(seg[frame:end], frame, set()):
            print("    %04X %-18s %s" % (i.addr, i.raw.hex(" "), i.text))
    print("FORBYTE-PROBE-OK" if good else "FORBYTE-PROBE-FAILED")
