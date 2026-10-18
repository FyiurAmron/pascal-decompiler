"""SWIAT-driven probes (far procedures).

 E1 Exit-vs-goto: `if W = 5 then Exit;` shape against
    `if W = 5 then goto LE;` (same distance). Identical
    transfers mean Exit can replace end-label gotos.
 E2 else-nesting: `if W <> 0 then goto LS else begin
    <body>; goto LT; end;` + trailing store. Duplicate-jmp
    quirk or clean (cmp,JE+3,JMP,body,JMP,store)?
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp.dosbox import compile_all

BODY = "\n".join(f"  W := W + {600 + i};" for i in range(6))

SRC = """program SW;
var
  W: Word;
procedure PE; far;
begin
  if W = 5 then Exit;
  W := 1;
end;
procedure PG; far;
label LE;
begin
  if W = 5 then goto LE;
  W := 1;
LE:
end;
procedure PN; far;
label LS, LT;
begin
  if W <> 0 then goto LS else begin
__BODY__
    goto LT;
  end;
LS:
  W := 2;
LT:
  W := 3;
end;
begin
  PE;
  PG;
  PN;
end.
""".replace("__BODY__", BODY)

if __name__ == "__main__":
    out = compile_all("7.01", {"SW": SRC}, timeout=180)
    exe = out.get("SW.EXE")
    if exe is None:
        print("BUILD FAILED")
        print(out.get("SW.LOG", b"").decode("latin1", "replace")[:1500])
    else:
        open("build/tmp/sw.exe", "wb").write(exe)
        print(f"built {len(exe)}B")
