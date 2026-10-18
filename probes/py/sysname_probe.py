import sys
sys.path.insert(0, "tests")
import dosbox

CANDS = {
    "SYSU": "unit System;\ninterface\nimplementation\nend.\n",
    "USESYS2": "program USESYS2;\nuses System;\nbegin\nend.\n",
}
out = dosbox.compile_all("7.01", CANDS)
for name in ("SYSU", "USESYS2"):
    print("=" * 20, name)
    if name + ".EXE" in out:
        print("LINKED-OK")
        continue
    if name + ".TPU" in out:
        print("COMPILED-OK (no EXE expected for unit)")
        continue
    log = out.get(name + ".LOG", b"").decode("latin1")
    print([l.strip() for l in log.splitlines() if "rror" in l][:4])
