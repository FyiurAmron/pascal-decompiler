"""Probe 7.01 jumps out of structured blocks (control-flow step 3).

Every game repeat body contains a `jmp F5C2` (program-exit goto
to body end), which the then-only rules reject. GOUT tests
whether TPC accepts leaving a repeat/if body: once via a real
`goto` statement, once via an inline `asm jmp` to a Pascal
label (the form our emitter would produce). If either
compiles, body_end-exits (only ever to the body's own end)
become legal loop/if body content.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/gout_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox

GOUT = """program GOUT;
label Lend;
var
  W: Integer;
begin
  repeat
    W := W + 1;
    if W > 100 then goto Lend;
  until W = 50;
Lend:
end.
"""

GOUT2 = """program GOUT2;
label Lend;
var
  W: Integer;
begin
  repeat
    W := W + 1;
    asm jmp Lend end;
  until W = 50;
Lend:
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"GOUT": GOUT, "GOUT2": GOUT2})
    for name in ("GOUT", "GOUT2"):
        if f"{name}.EXE" in out:
            print(f"{name}: COMPILES")
        else:
            log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
            line = [l for l in log.splitlines() if "Error" in l]
            print(f"{name}: FAILS {' / '.join(line[:2])}")
