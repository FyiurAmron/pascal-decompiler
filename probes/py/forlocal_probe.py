"""Probe 7.01: a local-counter `for` with a non-constant limit.

Context: OTCHLAN 0D57:0573 (and 22FD at 26E1) opens a loop with
`mov al, [S] ; xor ah, ah ; mov [bp-216h], ax ; mov ax, 1 ;
cmp ax, [bp-216h] ; jle +3 ; jmp END ; mov [bp-214h], ax ; jmp T ;
L: inc word [bp-214h] ; T: ...` and closes with
`mov ax, [bp-214h] ; cmp ax, [bp-216h] ; je +3 ; jmp L`. The rebuild
keeps that as asm over declared locals, and the string temps of the
statements after it land 2 bytes too high. Hypothesis: this is
`for I := 1 to Length(S) do`, whose limit word TPC allocates as a temp
at the frame bottom when it compiles the `for` (so every later temp
sits 2 bytes lower), not as a declared local.
Cases (S: a value string parameter, G: string global):
  FLA  G := S + ';'; for I := 1 to Length(S) do G := G + S;
  FLB  same statements, no loop (control)
  FLC  for I := 1 to Length(S) do G := G + S; then G := S + ';';
  FLI  FLA with `I: Integer` (which jcc the head and tail use)
  FLG  for I := 1 to Length(G) do S := S + G;  (a global bound)
  FLD  for I := Length(S) downto 1 do G := G + S;  (downto, Word)
  FLF  FLA with a body past short range (the far head and tail forms)
For each build prints P's frame size and `lea di, [bp-N]` depths.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/forlocal_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "FLA": "  G := S + ';';\n  for I := 1 to Length(S) do G := G + S;",
    "FLB": "  G := S + ';';\n  G := G + S;",
    "FLC": "  for I := 1 to Length(S) do G := G + S;\n  G := S + ';';",
    "FLI": "  G := S + ';';\n  for I := 1 to Length(S) do G := G + S;",
    "FLG": "  for I := 1 to Length(G) do S := S + G;",
    "FLD": "  for I := Length(S) downto 1 do G := G + S;",
    "FLF": "  G := S + ';';\n  for I := 1 to Length(S) do begin\n"
           + "    G := G + S;\n" * 12 + "  end;",
}

TEMPLATE = """program %s;
var G: string;
procedure P(S: string); far;
var I: %s;
begin
%s
end;
begin
  P('ab');
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, "Integer" if n == "FLI" else "Word", body)
            for n, body in CASES.items()}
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
        end = seg.find(b"\xca", frame) + 3
        print(name)
        for i in disassemble(seg[frame:end], frame, set()):
            print("    %04X %-18s %s" % (i.addr, i.raw.hex(" "), i.text))
