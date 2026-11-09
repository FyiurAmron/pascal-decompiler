"""Char-to-string coercion at a value-string parameter (OTCHLAN 0B86).

Game carries `lea di,[bp-T] ; push ss ; push di ; mov al,[0DD]
; push ax ; call str_of_char` feeding `P55CA(temp, G0C08,
G0C12)` with P55CA(A0: string; ...) - the putative source
passes G00DC[1] (a Char) straight to the string parameter.
Battery: char variable, string element, and literal controls -
call windows plus the 16 bytes of each System core named.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/str0b86_probe.py
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "OFC1": "P(C);",
    "OFC2": "P(S2[1]);",
    "OFC3": "S := C;",
}
TEMPLATE = """program %s;
var S: string; S2: string; C: Char;
procedure P(A0: string);
begin
end;
procedure Q;
begin
  C := 'a';
  S2 := 'xy';
  %s
end;
begin
  Q;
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
        end = seg.find(b"\x5d\xc3", frame) + 2
        print(name)
        ins = disassemble(seg[frame:end], frame, set())
        for n, insn in enumerate(ins):
            if insn.mnemonic != "lcall" or insn.far_call is None:
                continue
            print("  ---- seg %04X off %04X" % insn.far_call)
            for c in ins[max(0, n - 8):n + 1]:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))
            segv, off = insn.far_call
            base = segv * 16 + off
            print("  core:", bytes(mz.image[base:base + 16]).hex(" "))
