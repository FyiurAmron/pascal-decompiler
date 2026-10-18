import sys
sys.path.insert(0, "tests")
import dosbox
CANDS = {
    "OK1": "program OK1;\nvar G: Word;\nbegin\n  G := 1;\nend.\n",
    "LONGWIDE2": "program LONGWIDE2;\nvar G: Integer;\nbegin\n  G := G - LongInt(Random(3)) - 3;\nend.\n",
}
out = dosbox.compile_all("7.01", CANDS)
print("keys:", sorted(out.keys()))
for k in sorted(out.keys()):
    if k.endswith(".LOG"):
        print("----", k)
        print(out[k].decode("latin1")[:400])
