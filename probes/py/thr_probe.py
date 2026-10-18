"""Threshold probe: `if W <= 0 then goto L` with padded distances.

P-x: goto transfer dispensed at exactly +x via pad statements.
If TPC emits E9 at +125, the 553-site converts; EB confirms
the shortening rule and it stays db.
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp.dosbox import compile_all

PAD = "\n".join(f"  W := W + {400 + i};" for i in range(12))
# 12 assigns x 9B = 108B; plus label line: tune per case below.

SRC = """program THR;
var
  W: Word;
procedure P125; far;
label LE;
begin
  if W <= 0 then goto LE;
__PAD13__
LE:
  W := 3;
end;
procedure P127; far;
label LE;
begin
  if W <= 0 then goto LE;
__PAD14__
LE:
  W := 3;
end;
procedure P140; far;
label LE;
begin
  if W <= 0 then goto LE;
__PAD15__
LE:
  W := 3;
end;
begin
  P125;
  P127;
  P140;
end.
"""


def pad(n):
    return "\n".join(f"  W := W + {400 + i};" for i in range(n))


if __name__ == "__main__":
    # 9B per assign; want jmp-end -> target ~125/127/140:
    # disp = pads*9 + slack; solve roughly, then read exact disps.
    src = SRC.replace("__PAD13__", pad(13)).replace(
        "__PAD14__", pad(14)).replace("__PAD15__", pad(15))
    out = compile_all("7.01", {"THR": src}, timeout=180)
    exe = out.get("THR.EXE")
    if exe is None:
        print("BUILD FAILED")
        print(out.get("THR.LOG", b"").decode("latin1", "replace")[:1000])
    else:
        open("build/tmp/thr.exe", "wb").write(exe)
        print(f"built {len(exe)}B")
