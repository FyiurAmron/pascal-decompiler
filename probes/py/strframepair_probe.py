"""Frame-frame str_eq repeat (vision_streqframepair.md).

V1 is the vision as-written: program, near paramless Q with
`X, Y, Z: Byte; A: string[70]; B: string[71]`, B filled only
through P's open var-param, `repeat ReadLn(F, A); until A =
B`. The until site reproduces the game bytes exactly
(lea depths 74/146, jne-back d1) under 7.01 and 7.0. V1
needs {$V-}: M1-M4 pin sized-to-open-var-string as Error 26
under both toolchains' default strict checking (E1/E2/E4 fail
without it, compile with it; E3 pins inline sized formals as
ungrammatical), matching the game's own {$V-} (P47F5's A2 is
open by its 0xFF maxlen yet takes sized actuals). G1 pins the
far-unit P shape as equivalent modulo the call. P2 perturbs
the layout: B[70] and dropped-X both reproduce (74, 146)
(TPC pads to even length-byte depths), open B lands 330 and
swapped decls land (148, 76) - so the depths pin the
hi bytes but B[70]+pad and B[71] stay indistinguishable,
and the carve fills maximal.

Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/strframepair_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

V1 = """program V1;

{$V-}

var
  F: Text;

procedure P(B0: Boolean; B1: string; var B2: string);
begin
  B2 := B1;
end;

procedure Q;
var
  X, Y, Z: Byte;
  A: string[70];
  B: string[71];
begin
  Y := 1;
  Z := 2;
  A := 'x';
  P(True, 'lit' + A, B);
  repeat
    ReadLn(F, A);
  until A = B;
end;

begin
  Assign(F, 'f');
  Reset(F);
  Q;
end.
"""

def variant(pdecl, pcall):
    return V1.replace(
        "procedure P(B0: Boolean; B1: string; var B2: string);", pdecl
    ).replace("P(True, 'lit' + A, B);", pcall)


CASES = {
    "V1": V1,
    "E1": variant("procedure P(B0: Boolean; B1: string; var B2: string);",
                  "P(True, A, B);"),
    "E2": variant("procedure P(B0: Boolean; B1: string; var B2: string);",
                  "P(True, 'lit', B);"),
    "E3": variant("procedure P(B0: Boolean; B1: string; var B2: string[71]);",
                  "P(True, 'lit' + A, B);"),
    "E4": variant("procedure P(B0: Boolean; var B1: string; var B2: string);",
                  "P(True, A, B);"),
}

G1U = """unit G1U;

interface

procedure P(B0: Boolean; B1: string; var B2: string);

implementation

procedure P(B0: Boolean; B1: string; var B2: string);
begin
  B2 := B1;
end;

end.
"""

G1P = """program G1P;

{$V-}

uses G1U;

var
  F: Text;

procedure Q;
var
  X, Y, Z: Byte;
  A: string[70];
  B: string[71];
begin
  Y := 1;
  Z := 2;
  A := 'x';
  P(True, 'lit' + A, B);
  P(False, A, A);
  repeat
    ReadLn(F, A);
  until A = B;
end;

begin
  Assign(F, 'f');
  Reset(F);
  Q;
end.
"""

GCASES = {"G1U": G1U, "G1P": G1P}

M1 = """program M1;
procedure P(var S: string);
begin
  S := 'x';
end;
var A: string[20];
begin
  P(A);
end.
"""

M2 = """program M2;
procedure Q(S: string);
begin
end;
var A: string[20];
begin
  Q(A);
end.
"""

M3 = """program M3;
procedure P(var S: string);
begin
  S := 'x';
end;
var O: string;
begin
  P(O);
end.
"""

M4 = """program M4;
procedure P3(B0: Boolean; B1: string; var B2: string);
begin
  B2 := B1;
end;
var O1, O2: string;
begin
  P3(False, O1, O2);
end.
"""

MCASES = {"M1": M1, "M2": M2, "M3": M3, "M4": M4}

P2 = {
    "P2B70": V1.replace("B: string[71];", "B: string[70];"),
    "P2BOPEN": V1.replace("B: string[71];", "B: string;"),
    "P2NOX": V1.replace("X, Y, Z: Byte;", "Y, Z: Byte;"),
    "P2SWAP": V1.replace("A: string[70];\n  B: string[71];",
                         "B: string[71];\n  A: string[70];"),
}


def show_exe(tag, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
    ins = list(disassemble(seg, 0, relocs))
    print("%s main: %d insns" % (tag, len(ins)))
    prologues = [i.addr for i in ins
                 if i.raw == b"\x55"
                 and ins.index(i) + 1 < len(ins)
                 and ins[ins.index(i) + 1].raw == b"\x89\xe5"]
    print("  prologues: %s" % [hex(a) for a in prologues])
    for p in prologues:
        idx = next(n for n, i in enumerate(ins) if i.addr == p)
        window = ins[idx:idx + 6]
        for i in window:
            print("   %04x %-16s %s" % (i.addr, i.raw.hex(" "), i.text))
        print("   --")
    print("  two-lea-arm lcall sites:")
    depths = []
    for n in range(len(ins)):
        if n + 8 > len(ins):
            continue
        w = ins[n:n + 8]
        if w[0].mnemonic != "lea" or w[1].raw != b"\x16" \
                or w[2].raw != b"\x57":
            continue
        if w[3].mnemonic != "lea" or w[4].raw != b"\x16" \
                or w[5].raw != b"\x57":
            continue
        if w[6].mnemonic != "lcall" or w[7].mnemonic not in ("je", "jne"):
            continue
        for i in w:
            print("   %04x %-16s %s" % (i.addr, i.raw.hex(" "), i.text))
        print("   --")
        pair = []
        for i in (w[0], w[3]):
            raw = i.raw
            if len(raw) == 3:
                disp = int.from_bytes(raw[2:3], "little", signed=True)
            else:
                disp = int.from_bytes(raw[2:4], "little", signed=True)
            pair.append(-disp)
        depths.append(tuple(pair))
    print("  until-site depths: %s" % (depths,))
    return depths


def _run_cases(cases, tag, depths_want=None):
    out = dosbox.compile_all("7.01", cases, timeout=600)
    rc = 0
    for name in sorted(cases):
        if name + ".EXE" not in out:
            if name == "E3" and "Error 89" in out.get(
                    "E3.LOG", b"").decode("latin1", "replace"):
                print("E3 fails pinned (Error 89: inline sized "
                      "formal ungrammatical)")
                continue
            print(name, "COMPILE-FAILED")
            print(out.get(name + ".LOG", b"").decode("latin1",
                                                      "replace"))
            rc = 1
            continue
        if name == "E3":
            print("E3 UNEXPECTEDLY-COMPILED")
            rc = 1
            continue
        depths = show_exe("%s-%s" % (name, tag), out[name + ".EXE"])
        if depths_want is not None and name in depths_want \
                and depths != depths_want[name]:
            print("%s DEPTH-MISMATCH, want %s"
                  % (name, depths_want[name]))
            rc = 1
    return rc


def main():
    rc = 0
    if "--only-c" in sys.argv:
        return _run_cases(CASES, "7.01", {"V1": [(74, 146)]})
    if "--only-g" in sys.argv:
        for ver in ("7.01", "7.0"):
            gout = dosbox.compile_all(ver, GCASES, timeout=600)
            for name in ("G1U", "G1P"):
                ext = ".TPU" if name == "G1U" else ".EXE"
                if name + ext not in gout:
                    print("%s-%s COMPILE-FAILED" % (name, ver))
                    print(gout.get(name + ".LOG", b"").decode("latin1",
                                                              "replace"))
                    rc = 1
                    continue
                print("%s-%s compiled" % (name, ver))
                if name == "G1P":
                    depths = show_exe("G1P-" + ver, gout["G1P.EXE"])
                    if depths != [(74, 146)]:
                        print("G1P-%s DEPTH-MISMATCH" % ver)
                        rc = 1
        return rc
    if "--only-p2" in sys.argv:
        p2cases = dict(P2)
        p2cases["V1"] = V1
        p2out = dosbox.compile_all("7.01", p2cases, timeout=600)
        for name in sorted(p2cases):
            if name + ".EXE" not in p2out:
                print(name, "COMPILE-FAILED")
                print(p2out.get(name + ".LOG", b"").decode("latin1",
                                                           "replace"))
                rc = 1
                continue
            depths = show_exe(name + "-7.01", p2out[name + ".EXE"])
            if name == "V1" and depths != [(74, 146)]:
                print("V1-7.01 DEPTH-MISMATCH, want [(74, 146)]")
                rc = 1
        v70 = dosbox.compile_all("7.0", {"V1": V1}, timeout=600)
        if "V1.EXE" not in v70:
            print("V1-7.0 COMPILE-FAILED")
            rc = 1
        else:
            depths = show_exe("V1-7.0", v70["V1.EXE"])
            if depths != [(74, 146)]:
                print("V1-7.0 DEPTH-MISMATCH, want [(74, 146)]")
                rc = 1
        return rc
    if "--only-m" not in sys.argv:
        rc |= _run_cases(CASES, "7.01", {"V1": [(74, 146)]})
        for ver in ("7.01", "7.0"):
            gout = dosbox.compile_all(ver, GCASES, timeout=600)
            for name in ("G1U", "G1P"):
                ext = ".TPU" if name == "G1U" else ".EXE"
                if name + ext not in gout:
                    print("%s-%s COMPILE-FAILED" % (name, ver))
                    print(gout.get(name + ".LOG", b"").decode("latin1",
                                                              "replace"))
                    rc = 1
                    continue
                print("%s-%s compiled" % (name, ver))
                if name == "G1P":
                    depths = show_exe("G1P-" + ver, gout["G1P.EXE"])
                    if depths != [(74, 146)]:
                        print("G1P-%s DEPTH-MISMATCH" % ver)
                        rc = 1
    p2cases = dict(P2)
    p2cases["V1"] = V1
    p2out = dosbox.compile_all("7.01", p2cases, timeout=600)
    for name in sorted(p2cases):
        if name + ".EXE" not in p2out:
            print(name, "COMPILE-FAILED")
            print(p2out.get(name + ".LOG", b"").decode("latin1",
                                                       "replace"))
            rc = 1
            continue
        depths = show_exe(name + "-7.01", p2out[name + ".EXE"])
        if name == "V1":
            if depths != [(74, 146)]:
                print("V1-7.01 DEPTH-MISMATCH, want [(74, 146)]")
                rc = 1
            else:
                print("V1-7.01 depths pin (74, 146)")
    v70 = dosbox.compile_all("7.0", {"V1": V1}, timeout=600)
    if "V1.EXE" not in v70:
        print("V1-7.0 COMPILE-FAILED")
        print(v70.get("V1.LOG", b"").decode("latin1", "replace"))
        rc = 1
    else:
        depths = show_exe("V1-7.0", v70["V1.EXE"])
        if depths != [(74, 146)]:
            print("V1-7.0 DEPTH-MISMATCH, want [(74, 146)]")
            rc = 1
        else:
            print("V1-7.0 depths pin (74, 146)")
    for ver in ("7.01", "7.0"):
        mout = dosbox.compile_all(ver, MCASES, timeout=600)
        for name in sorted(MCASES):
            if name + ".EXE" not in mout:
                log = mout.get(name + ".LOG", b"").decode("latin1",
                                                          "replace")
                err = [ln for ln in log.splitlines() if "Error" in ln]
                if name == "M1" and any("Error 26" in ln
                                        for ln in err):
                    print("%s-%s fails pinned (Error 26: sized "
                          "actual to open var-string)" % (name, ver))
                    continue
                print("%s-%s COMPILE-FAILED %s" % (name, ver, err))
                rc = 1
                continue
            if name == "M1":
                print("%s-%s UNEXPECTEDLY-COMPILED" % (name, ver))
                rc = 1
                continue
            print("%s-%s compiled" % (name, ver))
    return rc


if __name__ == "__main__":
    sys.exit(main())
