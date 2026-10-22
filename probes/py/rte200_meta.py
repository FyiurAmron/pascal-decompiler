import hashlib
import sys
from pathlib import Path

sys.path.insert(0, ".")
from tpdecomp.stockunits import (
    StockPatch, _iter_tpus, recreate_patched_tpu, render_patch_file,
    stock_tpu_image, stock_unit_code,
)
from tpdecomp import tpu as _tpu

REPO = Path(".")
R = REPO / "build/tmp/rte200"


def stock_block(build, block=2):
    for e in stock_unit_code():
        if e.unit.lower() == "crt" and e.block == block \
                and e.build == build and len(e.code) > 200:
            return e.code
    raise ValueError(f"no stock Crt block {block} for {build}")


def block_base(provider_tpl, stock_tpu, block=2):
    """Sum of preceding block lengths (linked layout rule).

    Reproduces .patch.1's base 0x3B (13 + 46) for the 7.01 block.
    """
    unit = _tpu.parse_tpu(stock_tpu)
    return sum(len(b.code) for b in unit.blocks if b.index < block)


def placement(stock_tpu, code):
    hits = [pos for pos in range(len(stock_tpu) - len(code) + 1)
            if stock_tpu[pos:pos + len(code)] == code]
    assert len(hits) == 1, f"block placed {len(hits)}x"
    return hits[0]


# --- metadata, recomputed (never copied) ---
blk701 = stock_block("7.01")
assert stock_block("7.0") == blk701
stock7, src7, sha7, off7 = stock_tpu_image("Crt", "7.01")
assert src7 == "tools/tp701/TURBO.TPL", src7
assert (off7, placement(stock7, blk701)) == (0x9210, 0x7DB), \
    (hex(off7), hex(placement(stock7, blk701)))
assert block_base(REPO / src7, stock7) == 0x3B  # reproduces .patch.1
META7 = dict(unit="Crt", builds=("7.01", "7.0"), source=src7,
             source_sha256=sha7, tpu_offset=off7, block=2,
             block_tpu_offset=0x7DB, base=0x3B)

stockB, srcB, shaB, offB = stock_tpu_image("Crt", "BPL70N16")
assert srcB.endswith("BPL70N16/TURBO.TPL"), srcB
blkB = stock_block("BPL70N16")
assert placement(stockB, blkB) is not None
baseB = block_base(REPO / srcB, stockB)
print("BPL TURBO base rule:", hex(baseB))

# TPP-based BPL slice (stock_tpu_image prefers TURBO.TPL; slice TPP by hand)
tpp_path = REPO / "tools/bpo701.all/Addons/BPL70N16/TPP.TPL"
tpp_data = tpp_path.read_bytes()
stockP, offP = None, None
all_offs = sorted(off for off, _ in _iter_tpus(tpp_data))
for off, unit in _iter_tpus(tpp_data):
    if unit.name.lower() != "crt":
        continue
    idx = all_offs.index(off)
    end = all_offs[idx + 1] if idx + 1 < len(all_offs) else len(tpp_data)
    unit2 = _tpu.parse_tpu(tpp_data[off:end])
    if unit2.name.lower() == "crt":
        stockP, offP = bytes(tpp_data[off:end]), off
        break
assert stockP is not None
blkP = next(e.code for e in stock_unit_code()
            if e.unit.lower() == "crt" and e.build == "BPL70N16"
            and e.block == 2 and len(e.code) > 200
            and e.source.endswith("TPP.TPL"))
print("BPL TPP Crt blk2 len:", len(blkP))
shaP = hashlib.sha256(tpp_data).hexdigest()
srcP = "tools/bpo701.all/Addons/BPL70N16/TPP.TPL"
baseP = block_base(tpp_path, stockP)
print("BPL TPP base rule:", hex(baseP))

# --- R200FIX verification: replacement units differ ONLY in the FC window ---
fc_orig = bytes.fromhex("2d010083da007205263a1d74f3c387db")
fc_new = bytes.fromhex("e6ed2d010083da007205263a1d74f1c3")
import _rte200
r200_tpu = _rte200.member("r200fix_zip.zip", "CRT.TPU",
                          "x/r200fix_zip/CRT.TPU")
r200_tpp = _rte200.member("r200fix_zip.zip", "CRT.TPP",
                          "x/r200fix_zip/CRT.TPP")
if r200_tpu is None or r200_tpp is None:
    _rte200.skip("R200FIX CRT units")
for label, rp, base_code, at in [
        ("TPU", r200_tpu, blkB, 0x2A4),
        ("TPP", r200_tpp, blkP, 0x2BC)]:
    data = rp.read_bytes()
    (uoff, unit), = [(o, u) for o, u in _iter_tpus(data)
                     if u.name.lower() == "crt"]
    got = {b.index: bytes(b.code) for b in unit.blocks}
    base_blocks = {}
    src = tpp_data if label == "TPP" else Path(srcB and REPO / srcB).read_bytes()
    for o, u in _iter_tpus(src):
        if u.name.lower() == "crt":
            base_blocks = {b.index: bytes(b.code) for b in u.blocks}
    assert set(got) == set(base_blocks), (label, set(got), set(base_blocks))
    for bi, code in base_blocks.items():
        if bi == 2:
            continue
        assert got[bi] == code, f"{label} block {bi} differs too!"
    o, w = base_code, got[2]
    assert len(o) == len(w), (label, len(o), len(w))
    assert o[at:at + 16] == fc_orig, f"{label} FC-orig mismatch"
    assert w[at:at + 16] == fc_new, f"{label} FC-new mismatch"
    assert o[:at] == w[:at] and o[at + 16:] == w[at + 16:], \
        f"{label} diffs outside the FC window!"
    print(f"R200FIX {label}: only the 16B FC window differs "
          f"(block offset 0x{at:X})")

print("metadata + R200FIX verification complete")
