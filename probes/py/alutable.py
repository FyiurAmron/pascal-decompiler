import sys, itertools
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
regs16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
regs8 = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]
mns = ["mov", "add", "adc", "sub", "sbb", "cmp", "and", "or", "xor"]
stmts = []
for m in mns:
    for r in regs16:
        for s in regs16:
            stmts.append(f"{m} {r}, {s}")
    for r in regs8:
        for s in regs8:
            stmts.append(f"{m} {r}, {s}")
print("total stmts:", len(stmts))
srcs = {}
per = 300
for i in range(0, len(stmts), per):
    chunk = stmts[i:i+per]
    name = f"ALU{i//per}"
    body = "\n".join("    " + s for s in chunk)
    srcs[name] = f"program {name};\nprocedure P;\nbegin\n  asm\n{body}\n  end;\nend;\nbegin\n  P;\nend.\n"
out = dosbox.compile_all("7.0", srcs, timeout=600)
table = {}
for name in srcs:
    exe = out.get(name + ".EXE")
    if exe is None:
        print(name, "FAILED"); continue
    mz = parse_mz(exe)
    lines = [(x.text, x.raw.hex()) for x in disassemble(mz.image, 0, set()) if x.addr < mz.ip]
    # drop frame/check/epilogue lines, keep only the requested statements in order
    skip = {"push bp", "mov bp, sp", "mov sp, bp", "leave", "xor ax, ax",
            "pop bp", "ret", "retf"}
    body = [t for t in lines if not (t[0] in skip or t[0].startswith("lcall"))]
    idx = i = 0
    # map sequentially onto requested stmts for this chunk
    chunk = stmts[int(name[3:])*per:(int(name[3:])+1)*per]
    from collections import Counter
    missing = list((Counter(chunk) - Counter(t for t, _ in body)).elements())
    extra = list((Counter(t for t, _ in body) - Counter(chunk)).elements())
    if missing or extra:
        print(name, 'MISSING:', missing, 'EXTRA:', extra)
    it = iter(body)
    cur = next(it, None)
    for want in chunk:
        while cur is not None and cur[0] != want:
            cur = next(it, None)
        if cur is None:
            break
        table[want] = cur[1]
        cur = next(it, None)
print("table entries:", len(table))
import json
Path = __import__("pathlib").Path
Path("build/tmp/alu_table.json").write_text(json.dumps(table, indent=0, sort_keys=True))
div = {k: v for k, v in table.items() if k.startswith(("mov dx, ax", "mov ax, dx", "add ax, dx", "add dx, ax"))}
print("key forms:", div)
