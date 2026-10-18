import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
from probes import PARAM_SRC
from tpdecomp import dosbox
out = dosbox.compile_all("7.01", {"PARAM": PARAM_SRC}, timeout=600)
if "PARAM.EXE" not in out:
    print("REJECTED")
    print(out.get("PARAM.LOG", b"").decode("latin1", "replace")[-1500:])
else:
    print("COMPILED", len(out["PARAM.EXE"]))
    open("build/tmp/PARAM.EXE", "wb").write(out["PARAM.EXE"])
