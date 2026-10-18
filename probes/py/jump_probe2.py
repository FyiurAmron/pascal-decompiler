"""Probe labeled-empty statements + goto transfer threshold (slots TBD).

 P9 empty-label: `LS:;` (labeled empty statement) legality, zero bytes,
     and goto-to-it encoding.
 P10 threshold: `if/goto` transfer encoding at disp ~135/~145 (EB<->E9).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/jump_probe2.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp.dosbox import compile_all

PAD22 = "\n".join(f"  W := W + {200 + i};" for i in range(22))
PAD24 = "\n".join(f"  W := W + {300 + i};" for i in range(24))

SRC = """program Q2;
var
  W: Word;
procedure PS; far;
label LS;
begin
  if W = 5 then goto LS;
  W := 1;
LS:;
  W := 2;
end;
procedure PT1; far;
label LT;
begin
  if W = 5 then goto LT;
__PAD22__
LT:
  W := 3;
end;
procedure PT2; far;
label LT;
begin
  if W = 5 then goto LT;
__PAD24__
LT:
  W := 3;
end;
begin
  PS;
  PT1;
  PT2;
end.
""".replace("__PAD22__", PAD22).replace("__PAD24__", PAD24)

if __name__ == "__main__":
    out = compile_all("7.01", {"Q2": SRC}, timeout=180)
    exe = out.get("Q2.EXE")
    if exe is None:
        print("BUILD FAILED")
        print(out.get("Q2.LOG", b"").decode("latin1", "replace")[:2000])
    else:
        open("build/tmp/q2.exe", "wb").write(exe)
        print(f"built {len(exe)}B")
