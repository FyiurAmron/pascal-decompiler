import sys
sys.path.insert(0, ".")
from tpdecomp.stockunits import stock_unit_code
from tpdecomp.disasm import disassemble

stock = {}
for e in stock_unit_code():
    if e.unit.lower() == "crt" and e.block == 2 and len(e.code) >= 200:
        stock[e.build] = e.code
blk = stock["7.01"]
assert stock["7.0"] == blk
SEG_BASE = 0x3B

pro = bytes.fromhex("33c0a20000a20500a2060040a20000")
assert blk[0x27:0x36] == pro, blk[0x27:0x36].hex()
assert blk[0x36:0x40] == bytes.fromhex("8e060000bf6c00268a1d")
assert blk[0x40:0x48] == bytes.fromhex("263a1d74fb268a1d")
assert blk[0x48:0x56] == bytes.fromhex("b8e4ff99e83c02f7d0f7d2b93700")
assert blk[0x56:0x5B] == bytes.fromhex("f7f1a30000")

ORIG = blk[0x27:0x5B]
assert len(ORIG) == 0x34

NEW = (bytes.fromhex("33c0a3000040a30000")
       + blk[0x36:0x40]
       + bytes.fromhex("263a1d74fb")
       + blk[0x48:0x56]
       + bytes.fromhex("3bd17205b8ffffeb02")
       + bytes.fromhex("f7f1")
       + blk[0x58:0x5B])
assert len(NEW) == len(ORIG), (len(NEW), len(ORIG))

# fix shifted call: site was block 0x4C (disp 0x23C -> target 0x28B);
# now at 0x43, so disp = 0x28B - 0x46 = 0x245
NEW = bytearray(NEW)
cpos = 9 + 10 + 5 + 4  # prologue' + middle-a + cmp/je + seed/cdq
assert NEW[cpos:cpos + 3] == bytes.fromhex("e83c02"), NEW[cpos:cpos + 3].hex()
NEW[cpos:cpos + 3] = bytes.fromhex("e84502")
NEW = bytes(NEW)

full = blk[:0x27] + NEW + blk[0x5B:]
assert len(full) == len(blk)
guard = bytes.fromhex("3bd17205b8ffffeb02")
assert full.count(guard) == 1
print("guard at block offset:", hex(full.find(guard)))

ins = list(disassemble(full, SEG_BASE, set()))
calls = [i for i in ins if i.mnemonic == "call" and 0x70 <= i.addr <= 0x80]
print("calls:", [(hex(i.addr), i.text) for i in calls])
assert any("0x2c6" in i.text for i in calls), "call target broken!"
joined = " ".join(i.text for i in ins)
for frag in ["cmp dx, cx", "jb", "mov ax, 0xffff", "div cx",
             "mov word ptr [0], ax"]:
    assert frag in joined, f"shape missing: {frag}"
    assert frag in joined, f"shape missing: {frag}"
# prologue shape: xor; mov word; inc; mov word (addresses zeroed in TPU form)
assert "mov word ptr [0], ax" in joined
print("shape OK")

spans = []
j, n = 0, len(ORIG)
while j < n:
    if ORIG[j] != NEW[j]:
        k = j
        while k < n and ORIG[k] != NEW[k]:
            k += 1
        spans.append((0x27 + j, ORIG[j:k], NEW[j:k]))
        j = k
    else:
        j += 1
print(f"carved {len(spans)} spans:")
for off, o, w in spans:
    print(f"  0x{off:X} ({len(o)}B) {o.hex()} -> {w.hex()}")
assert all(len(o) == len(w) and o != w for _, o, w in spans)
assert any(guard in w for _, _, w in spans)
open("build/tmp/tppatch_spans.txt", "w").write(
    "\n".join(f"{off:X} {o.hex()} {w.hex()}" for off, o, w in spans) + "\n")
print("spans saved")
