"""Probe the hinted lowerings exactly.

 H1 if-goto-else: `if W <> 0 then goto LS else begin W := 1;
    goto LT; end;` must lower to cmp, JE+3, JMP / body / JMP
    for the hinted nesting to reproduce the loot bytes.
 H2 transfer-at-125: `if W <= 0 then goto L` with the transfer
    dispensed at exactly +125 (pad-tuned). E9 converts the
    553-site; EB confirms the wall at the exact distance.
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp.dosbox import compile_all

PAD125 = "\n".join(f"  W := W + {500 + i};" for i in range(13))
# 13 assigns x 9B = 117B; jmp-end -> target = 117 + slack.

SRC = """program HINT;
var
  W: Word;
procedure PH; far;
label LS, LT;
begin
  if W <> 0 then goto LS else begin W := 1; goto LT; end;
LS:
  W := 2;
LT:
  W := 3;
end;
procedure PT125; far;
label LE;
begin
  if W <= 0 then goto LE;
__PAD13__
LE:
  W := 3;
end;
begin
  PH;
  PT125;
end.
"""


def pad(n):
    return "\n".join(f"  W := W + {500 + i};" for i in range(n))


if __name__ == "__main__":
    # tune: 9B/assign; want jmp-end->LE ~= +125.
    # jmp sits after cmp(5)+jg/jne(2): body 13*9=117 + label.
    # disp = 117 + (LE line offset). read exact below.
    src = SRC.replace("__PAD13__", pad(13))
    out = compile_all("7.01", {"HINT": src}, timeout=180)
    exe = out.get("HINT.EXE")
    if exe is None:
        print("BUILD FAILED")
        print(out.get("HINT.LOG", b"").decode("latin1", "replace")[:1500])
    else:
        open("build/tmp/hint.exe", "wb").write(exe)
        print(f"built {len(exe)}B")
