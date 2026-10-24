"""Probe 7.0: can source code name a System helper's code address?

Context: the OTCHLAN bundle still holds ~2000 raw `call TPDR1BAE + off`
asm calls into System helpers (StrEqual 0B5Bh, StackCheck 0530h,
WriteLn/str helpers). They resolve only against the extracted System OBJ
(TPD1BAE), which therefore cannot be demoted. Premise under test: TP 7
gives source no name for System's internal helpers, so such a call
cannot be spelled against the implicit System and the sites must become
Pascal statements. Cases (each one statement; compile result printed):
  SN1  asm call UpCase end              (public System function, BASM)
  SN2  asm call System.UpCase end       (qualified)
  SN3  P := @UpCase;                    (address of a System routine)
  SN4  asm call System.@StrEqual end    (Delphi-style helper name)
  SN5  asm call StrEqual end            (bare helper name)
  SN6  asm call System end              (the unit itself)
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/sysname_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox

CASES = {
    "SN1": "asm call UpCase end;",
    "SN2": "asm call System.UpCase end;",
    "SN3": "P := @UpCase;",
    "SN4": "asm call System.@StrEqual end;",
    "SN5": "asm call StrEqual end;",
    "SN6": "asm call System end;",
}

TEMPLATE = """program %s;
var P: Pointer;
begin
  %s
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, body) for n, body in CASES.items()}
    out = dosbox.compile_all("7.0", srcs)
    for name, body in CASES.items():
        if name + ".EXE" in out:
            print("%s compiles: %s" % (name, body))
            continue
        log = out.get(name + ".LOG", b"").decode("latin1").strip()
        err = [l for l in log.splitlines() if "rror" in l]
        print("%s FAILS: %s -> %s" % (name, body, err[:1]))
