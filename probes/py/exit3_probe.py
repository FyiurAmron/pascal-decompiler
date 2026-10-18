"""Far-join guard lowering: nested if vs Exit, both polarities.

The artifacts' piece-head guards look like
    cmp [X], N ; je +3 ; jmp EXIT ; <body>
(an exact-condition jcc over a transfer to the exit). Which
spelling reproduces that when the join is FAR?

ZA: if A = 0 then begin <long> end;   (nested, true body)
ZB: if A <> 0 then Exit; <long>       (early exit)
ZC: if A <> 0 then begin <long> end;  (nested, false body)
ZD: if A = 0 then Exit; <long>        (early exit, other polarity)
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

LONG = ["    B := B + 1;"] * 20
HEAD = ["program %s;", "var A, B: Integer;", "{$S-}", "procedure P;",
        "begin"]


def build(name, lines):
    return "\r\n".join([HEAD[0] % name] + HEAD[1:] + lines +
                       ["end;", "begin", "  A := 0; B := 0;", "  P;",
                        "end."])


CASES = {
    "ZA": build("ZA", ["  if A = 0 then begin"] + LONG + ["  end;"]),
    "ZB": build("ZB", ["  if A <> 0 then Exit;"] + LONG),
    "ZC": build("ZC", ["  if A <> 0 then begin"] + LONG + ["  end;"]),
    "ZD": build("ZD", ["  if A = 0 then Exit;"] + LONG),
}

if __name__ == "__main__":
    for ver in sys.argv[1:] or ["7.01", "7.0"]:
        out = dosbox.compile_all(ver, CASES, timeout=600)
        for name in sorted(CASES):
            exe = out.get(name + ".EXE")
            if exe is None:
                print(ver, name, "REJECTED")
                continue
            mz = parse_mz(exe)
            lo = mz.cs * 16
            seg = mz.image[lo:lo + 0x4000]
            print("== %s %s" % (ver, name))
            for i in disassemble(seg, 0, set()):
                if 0x14 <= i.addr <= 0x30 or 0xA8 <= i.addr <= 0xC0:
                    print("   %04X %-16s %s" % (i.addr, i.raw.hex(" "),
                                                i.text))
