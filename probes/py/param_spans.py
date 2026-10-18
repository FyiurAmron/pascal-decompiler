import sys, re
sys.path.insert(0, ".")
from pathlib import Path
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
param = Path("build/tmp/PARAM.EXE")
if not param.is_file():
    import subprocess
    root = Path(__file__).resolve().parents[2]
    subprocess.run([sys.executable, str(root / "probes" / "py"
                                        / "param_compile.py")],
                   cwd=root, check=True)
mz = parse_mz(param.read_bytes())
img = mz.image
lo = mz.cs * 16
code = img[lo:]
pros = [m.start() for m in re.finditer(b"\x55\x89\xe5", code)]
insns = disassemble(code, 0, set())
names = ["VB","VI","VW","VL","VR","VB2","VC","WV","WL","WS","VS","VS20","PM","FB","FW","FL","FR","FS","FP","FFar","FFarF","LP","Outer","Inner","PC","PU","main"]
for k, p in enumerate(pros):
    q = pros[k+1] if k+1 < len(pros) else p + 0x120
    label = names[k] if k < len(names) else f"P{k}"
    print(f"=== {label} at {p:04X}")
    for i in insns:
        if p <= i.addr < q:
            print(f"    {i.addr:04X}: {i.raw.hex():<14} {i.text}")
