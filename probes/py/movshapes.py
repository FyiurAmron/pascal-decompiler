import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
shapes = {
 "S1": "W := B + ($2DF - W2);",
 "S2": "W := ($2DF - W2) + B;",
 "S3": "W := B + W1 - W2;",
 "S4": "W := IB + ($2DF - W2);",
 "S5": "L := B + ($2DF - W2);",
}
decls = {"S1": "var B: ShortInt; W1, W2, W: Word;",
         "S2": "var B: ShortInt; W1, W2, W: Word;",
         "S3": "var B: ShortInt; W1, W2, W: Word;",
         "S4": "var IB: Integer; W1, W2, W: Word;",
         "S5": "var B: ShortInt; W1, W2: Word; L: LongInt;"}
srcs = {k: f"program {k};\n{decls[k]}\nbegin\n  {v}\nend.\n" for k, v in shapes.items()}
out = dosbox.compile_all("7.0", srcs, timeout=300)
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED"); continue
    mz = parse_mz(exe)
    lines = [(f"{i.raw.hex()}", i.text) for i in disassemble(mz.image, 0, set())
             if mz.ip <= i.addr and i.mnemonic in ("mov", "add", "sub", "cbw", "cwde")]
    print(f"== {k}: {shapes[k]}")
    for raw, text in lines:
        print(f"   {raw:10s} {text}")
