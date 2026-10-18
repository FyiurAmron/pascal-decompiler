"""Fresh SYSDROP probes: can anything name implicit System without converting?

Load-bearing for the TPD1C71 endgame: if no BASM/Pascal spelling calls
implicit System's internals, raw sites must convert to Pascal (which
lowers to those calls itself). Prior results are re-derived here, not
quoted.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox

PROG_DUP = """program Dup;
uses System;
begin
end.
"""

# File must be SYSTEM.PAS for `unit System`.
UNIT_SYSTEM = """unit System;
interface
implementation
end.
"""

USE_SYSTEM_UNIT = """program UseS;
uses System;
begin
end.
"""

EXT_NO_OBJ = """program ExtNo;
procedure ExtProc; external;
begin
  ExtProc;
end.
"""

# Positive control: Pascal statements lower to System helper calls with
# no System unit anywhere in the project (how every probe already links).
POSITIVE = """program Pos;
var
  W: Word;
begin
  W := 1;
  WriteLn(W);
end.
"""

sources = {
    "SYSDUP": PROG_DUP,
    "EXTNOOBJ": EXT_NO_OBJ,
    "POSITIV": POSITIVE,
}
out = dosbox.compile_all("7.0", sources, timeout=300)
for name in sources:
    exe = f"{name}.EXE"
    log = out.get(f"{name}.LOG", b"").decode("latin-1", "replace")
    errlines = [l.strip() for l in log.splitlines()
                if "rror" in l or "atal" in l]
    print(f"{name}: EXE={'yes' if exe in out else 'no'} "
          f"errors={errlines[:4] if errlines else None}")

# `unit System` must compile as its own file named SYSTEM.
out2 = dosbox.compile_all("7.0", {"SYSTEM": UNIT_SYSTEM}, timeout=300)
log = out2.get("SYSTEM.LOG", b"").decode("latin-1", "replace")
errlines = [l.strip() for l in log.splitlines() if "rror" in l or "atal" in l]
print(f"SYSTEM unit: TPU={'SYSTEM.TPU' in out2} errors={errlines[:4] if errlines else None}")
