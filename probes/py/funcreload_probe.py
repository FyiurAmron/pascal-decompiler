"""Probe 7.01: does a scalar function append its own result reload?

Context: the unit renderer declares OTCHLAN 0D57:66A7/6779/6877 as
`function ...: Word` and 13ED:3645/3767, 17C6:0386 as `: Boolean`
from their exit idiom (`mov ax, [bp-2]` / `mov al, [bp-1]` right before
the epilogue), but keeps that reload as the last asm line. The link
then holds the reload twice (+3 bytes per function). Hypothesis: TPC
emits `mov ax, [bp-2]` (Word) or `mov al, [bp-1]` (Boolean) after a
function's statement part itself, whatever the body is, so the
original's last instruction must not be rendered.
Cases (each a far function whose body is one asm block):
  FRW   function F: Word;  begin asm mov word ptr [bp-2], 7 end; end;
  FRB   function F: Boolean; begin asm mov byte ptr [bp-1], 1 end; end;
  FRWR  as FRW, plus `mov ax, word ptr [bp-2]` at the end of the asm
  FRBT  function F(S: string): Boolean; begin if S = 'a' then F := True; end;
        (a one-sided Boolean result with a value string: does the copy
        sit below the result word, at [bp-102h]?)
For each build prints F's instructions.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/funcreload_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "FRW": ("Word", "mov word ptr [bp-2], 7"),
    "FRB": ("Boolean", "mov byte ptr [bp-1], 1"),
    "FRWR": ("Word", "mov word ptr [bp-2], 7\n    mov ax, word ptr [bp-2]"),
}

ONESIDED = """program FRBT;
{$S-}
var G: Word;
function F(S: string): Boolean; far;
begin
  if S = 'a' then F := True;
end;
begin
  if F('b') then G := 1;
end.
"""

TEMPLATE = """program %s;
{$S-}
var G: Word;
function F: %s; far;
begin
  asm
    %s
  end;
end;
begin
  if F = F then G := 1;
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, t, body) for n, (t, body) in CASES.items()}
    srcs["FRBT"] = ONESIDED
    out = dosbox.compile_all("7.01", srcs)
    for name in list(CASES) + ["FRBT"]:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(name, "FAILED:", log.splitlines()[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frame = seg.find(b"\x55\x89\xe5")
        end = min(x for x in (seg.find(b"\xcb", frame) + 1,
                              seg.find(b"\xca", frame) + 3) if x > 2)
        print(name)
        for i in disassemble(seg[frame:end], frame, set()):
            print("    %04X %-18s %s" % (i.addr, i.raw.hex(" "), i.text))
