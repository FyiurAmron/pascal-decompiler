"""Probe which structured statements share the bytes of a goto spelling.

Hypothesis: TPC picks jump sizes from the distance alone, so a guard goto
over more than 127 bytes equals an `if` block, a rotated loop with constant
bounds equals `for`, and Continue, Break and Exit equal a goto to their
target. A short guard goto keeps one more jump than the `if` block.
Each case compares two bodies, once with a short and once with a long body.

Cases: guard, ifelse, for, fornest, continue, break, repcont, while,
repeat, exit, boolguard, andguard. TPC 7.01 and 7.0.

Run: python3 probes/py/structured_jump_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import emu
from tpdecomp.tpu import parse_tpu

FILL = "W := W * 3 + 1; "
CASES = {
    "guard": ("if A = 0 then goto 1; {F} 1: W := 5;",
              "if A <> 0 then begin {F} end; 1: W := 5;"),
    "ifelse": ("if A = 0 then goto 1; {F} goto 2; 1: W := 7; {F} 2: W := 5;",
               "if A <> 0 then begin {F} end else begin W := 7; {F} end; 2: W := 5;"),
    "for": ("I := 1; goto 1; 2: Inc(I); 1: {F} if I <> 9 then goto 2; W := 5;",
            "for I := 1 to 9 do begin {F} end; W := 5;"),
    "forrep": ("I := 1; goto 1; repeat Inc(I); 1: {F} until I = 9; W := 5;",
               "for I := 1 to 9 do begin {F} end; W := 5;"),
    "fordown": ("I := 9; goto 1; 2: Dec(I); 1: {F} if I <> 1 then goto 2; W := 5;",
                "for I := 9 downto 1 do begin {F} end; W := 5;"),
    "continue": ("for I := 1 to 9 do begin if A = 0 then goto 1; {F} W := 4; 1: end; W := 5;",
                 "for I := 1 to 9 do begin if A = 0 then Continue; {F} W := 4; end; W := 5;"),
    "break": ("for I := 1 to 9 do begin if A = 0 then goto 1; {F} W := 4; end; 1: W := 5;",
              "for I := 1 to 9 do begin if A = 0 then Break; {F} W := 4; end; W := 5;"),
    "repcont": ("repeat if A = 0 then goto 1; {F} W := 4; 1: until B = 0; W := 5;",
                "repeat if A = 0 then Continue; {F} W := 4; until B = 0; W := 5;"),
    "repbreak": ("repeat if A = 0 then goto 1; {F} W := 4; until B = 0; 1: W := 5;",
                 "repeat if A = 0 then Break; {F} W := 4; until B = 0; W := 5;"),
    "while": ("2: if A = 0 then goto 1; {F} W := 4; goto 2; 1: W := 5;",
              "while A <> 0 do begin {F} W := 4; end; W := 5;"),
    "whilecont": ("while A <> 0 do begin if B = 0 then goto 1; {F} W := 4; 1: end; W := 5;",
                  "while A <> 0 do begin if B = 0 then Continue; {F} W := 4; end; W := 5;"),
    "forever": ("2: {F} W := 4; goto 2;", "while True do begin {F} W := 4; end;"),
    "foreverrep": ("2: {F} W := 4; goto 2;", "repeat {F} W := 4; until False;"),
    "repeat": ("2: {F} W := 4; if A <> 0 then goto 2; W := 5;",
               "repeat {F} W := 4; until A = 0; W := 5;"),
    "exit": ("if A = 0 then goto 1; {F} W := 5; 1:", "if A = 0 then Exit; {F} W := 5;"),
    "boolguard": ("if not C then goto 1; {F} 1: W := 5;", "if C then begin {F} end; W := 5;"),
    "boolguard2": ("if C then goto 1; {F} 1: W := 5;", "if not C then begin {F} end; W := 5;"),
    "andguard": ("if A = 0 then goto 1; if B = 0 then goto 1; {F} 1: W := 5;",
                 "if (A <> 0) and (B <> 0) then begin {F} end; W := 5;"),
    "nestguard": ("if A = 0 then goto 1; if B = 0 then goto 1; {F} 1: W := 5;",
                  "if A <> 0 then if B <> 0 then begin {F} end; W := 5;"),
    "orguard": ("if A = 0 then goto 1; if B = 0 then goto 1; {F} W := 6; 1: W := 5;",
                "if (A = 0) or (B = 0) then goto 1; {F} W := 6; 1: W := 5;"),
    "caseend": ("case A of 1: begin if B = 0 then goto 1; {F} end; 2: W := 3; end; 1: W := 5;",
                "case A of 1: begin if B <> 0 then begin {F} end; end; 2: W := 3; end; W := 5;"),
}


def unit(name, body, scale):
    body = body.replace("{F}", FILL * scale).replace("; ", ";\n  ")
    return (f"unit {name};\ninterface\nprocedure P(A, B: Byte; C: Boolean);\nimplementation\n"
            "var W: Word; I: Byte;\nprocedure P(A, B: Byte; C: Boolean);\nlabel 1, 2;\n"
            f"begin\n  {body}\nend;\nend.\n")


if __name__ == "__main__":
    for version in ("7.01", "7.0"):
        units = {}
        for n, pair in enumerate(CASES.values()):
            for side, body in enumerate(pair):
                for scale in (1, 20):
                    name = f"U{n:02d}{'AB'[side]}{scale:02d}"
                    units[name] = unit(name, body, scale)
        out = emu.compile_all(version, units)
        for n, case in enumerate(CASES):
            row = []
            for scale in (1, 20):
                codes = []
                for side in "AB":
                    name = f"U{n:02d}{side}{scale:02d}"
                    tpu = out.get(name + ".TPU")
                    if tpu is None:
                        codes.append(None)
                        print(name, out.get(name + ".LOG", b"")[-200:])
                    else:
                        codes.append(parse_tpu(tpu).blocks[0].code)
                same = None not in codes and codes[0] == codes[1]
                row.append(f"{same!s:5} ({', '.join(str(len(c or b'')) for c in codes)})")
            print(f"{version} {case:11} short {row[0]:18} long {row[1]}")
