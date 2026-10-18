import sys, difflib
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
from pathlib import Path
from tpdecomp.mz import parse_mz
from tpdecomp.project import reconstruct_bundle, link_objects
from tpdecomp import dosbox
data = Path("build/tmp/PARAM.EXE").read_bytes()
mz = parse_mz(data)
bundle = reconstruct_bundle(data, "PARAM.EXE")
sources = {fn[:-4]: c for fn, c in bundle.items() if fn.endswith(".PAS")}
print("sources:", sorted(sources))
out = dosbox.compile_make("7.01", sources, "PARAM", objects=link_objects(bundle), timeout=600)
print("keys:", sorted(out.keys()))
if "PARAM.EXE" not in out:
    print(out.get("PARAM.LOG", b"")[-600:].decode("latin1", "replace"))
    raise SystemExit(1)
nmz = parse_mz(out["PARAM.EXE"])
a = mz.image[mz.cs*16:]
b = nmz.image[nmz.cs*16:]
n = min(len(a), len(b))
sm = difflib.SequenceMatcher(None, a[:n], b[:n], autojunk=False)
print(f"orig {len(a)} rebuilt {len(b)} ratio {sm.ratio():.4f}")
