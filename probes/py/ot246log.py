import sys
sys.path.insert(0, "tests")
import dosbox
BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))
CANDS = {
    "OT246F": "program OT246F;\nvar X: Integer;\nvar Y, G: Word;\nbegin\n  if (X = 0) or (Y <= 246) then begin\n%s\n  end;\n  G := 0;\nend.\n" % BIG,
}
out = dosbox.compile_all("7.01", CANDS)
print(sorted(out.keys()))
print(out.get("OT246F.LOG", b"").decode("latin1")[:500])
