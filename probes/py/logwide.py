import sys
sys.path.insert(0, "tests")
import emu
CANDS = {
    "LONGWIDE2": "program LONGWIDE2;\nvar G: Integer;\nbegin\n  G := G - LongInt(Random(3)) - 3;\nend.\n",
}
out = emu.compile_all("7.01", CANDS)
print(sorted(out.keys()))
print(out.get("LONGWIDE2.LOG", b"").decode("latin1")[:600])
