import sys
sys.path.insert(0, ".")
from pathlib import Path
from tpdecomp.tpu import parse_tpu
from tpdecomp.disasm import disassemble
tpu_path = Path("build/tmp/LOCU.TPU")
if not tpu_path.is_file():
    import loc_probe  # producer: compiles and saves build/tmp/LOCU.TPU
tpu = parse_tpu(tpu_path.read_bytes())
print("procs:", [(p.name, p.entry) for p in tpu.procs])
for b in tpu.blocks:
    ins = disassemble(bytes(b.code), 0, set())
    head = " | ".join(i.text for i in ins[:9])
    tail = " | ".join(i.text for i in ins[-2:])
    print(f"block {b.index} size={b.size}: HEAD[{head}] TAIL[{tail}]")
