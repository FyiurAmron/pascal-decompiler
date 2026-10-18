"""Step 0: reproduce TPC 7.01 callee-cleanup convention."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

SRC = """program T;
var g: integer;
procedure P(a, b: integer; var c: longint; s: string);
begin g := a + b; c := g; WriteLn(s); end;
function F(x: longint): longint;
begin F := x + 1 end;
var l: longint;
begin P(1, 2, l, 'hi'); l := F(l); WriteLn(l); end.
"""
out = dosbox.compile_make("7.01", {"T": SRC}, "T", timeout=600)
if "T.EXE" not in out:
    print("REJECTED", out.get("T.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["T.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:]
insns = disassemble(code, 0, set())
print("=== P and F prologues/epilogues/calls:")
for i in insns:
    t = i.text
    if i.mnemonic in ("ret", "retf") or "bp" in t and i.mnemonic in ("push", "mov", "sub") \
            or (i.mnemonic == "call" and i.addr < 0x60) or "push" in t:
        print(f"    {i.addr:04X}: {i.raw.hex():<12} {t}")
