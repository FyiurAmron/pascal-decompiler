"""Probes for Crt routine call codegen (TODO item 5 follow-up).

CRT1: argless + const-arg calls - ClrScr; NoSound; Delay(5000);
Sound(200); TextColor(14). Expect bare far calls for the
armless pair and `mov ax, imm; push ax` / `mov al, imm; push ax`
+ far call for the rest.

CRT2: variable args - Delay(W); Sound(W); TextColor(B);
TextBackground(B); TextBackground(W2) with Word W/W2 and Byte B.
Expect `mov ax, [w]; push ax` and `mov al, [b]; push ax`;
the W2 case decides how a word variable passes a byte parameter.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/crtcall_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

CRT = """unit CRTU;
interface
procedure P; far;
procedure Q; far;
implementation
uses Crt;
var W, W2: Word; B: Byte; I: Integer;
procedure P;
begin
  ClrScr;
  NoSound;
  Delay(5000);
  Sound(200);
  TextColor(14);
end;
procedure Q;
begin
  Delay(W);
  Sound(W);
  TextColor(B);
  TextBackground(B);
  TextBackground(W2);
  Delay(I);
  Sound(I);
  TextColor(I);
  TextBackground(I);
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"CRTU": CRT})
    if "CRTU.TPU" not in out:
        print("FAILED", out.get("CRTU.LOG", b"").decode("latin1"))
    else:
        for block in parse_tpu(out["CRTU.TPU"]).blocks:
            print("CRTU block", len(block.code), block.code.hex(" "))
