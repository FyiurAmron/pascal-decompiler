import sys
sys.path.insert(0, ".")
from pathlib import Path
from tpdecomp.stockunits import _iter_tpus, stock_unit_code

R = "build/tmp/rte200"

# 1. stock Crt block 2 baselines
stocks = {}
for e in stock_unit_code():
    if e.unit.lower() == "crt" and e.block == 2 and len(e.code) >= 200:
        stocks.setdefault(e.build, e)
for build in ("7.01", "7.0", "5.5", "BPL70N16"):
    e = stocks.get(build)
    if e is None:
        print(f"stock Crt blk2 {build}: MISSING")
        continue
    div = e.code.find(bytes.fromhex("f7d0f7d2b93700"))
    print(f"stock Crt blk2 {build}: len={len(e.code)} "
          f"src={e.source} div-off={hex(div) if div >= 0 else None}")


def crt_blocks(path):
    """(offset, unit-name, [block codes]) for Crt units in a TPL/TPU file."""
    data = Path(path).read_bytes()
    out = []
    for off, unit in _iter_tpus(data):
        if unit.name.lower() == "crt":
            out.append((off, [bytes(b.code) for b in unit.blocks]))
    return out


# 2. shipped TPLs
for f in ["x/bppatch/TPP.TPL", "x/tp7crtpt/TPP.TPL", "x/tp7crtpt/TURBO.TPL"]:
    p = f"{R}/{f}"
    try:
        units = crt_blocks(p)
    except Exception as err:
        print(f"{f}: PARSE-FAIL {err}")
        continue
    if not units:
        print(f"{f}: no Crt unit found")
        continue
    for off, blocks in units:
        lens = [len(b) for b in blocks]
        print(f"{f} @0x{off:X}: {len(blocks)} blocks lens={lens}")
        big = max(blocks, key=len)
        for build in ("7.01", "7.0"):
            s = stocks[build].code
            print(f"   vs stock {build} blk2({len(s)}B): "
                  f"big-block len-match={len(big) == len(s)}")

# 3. R200FIX .FC original hunt in all stock Crt code
fc_orig = bytes.fromhex("2d010083da007205263a1d74f3c387db")
print("R200FIX-FC-orig hunt:")
for e in stock_unit_code():
    if e.unit.lower() == "crt" and len(e.code) >= 200:
        idx = e.code.find(fc_orig)
        if idx >= 0:
            print(f"   FOUND in {e.build} blk{e.block} @0x{idx:X} src={e.source}")
print("   (no FOUND line above = absent from all stock bases)")

# 4. replacement Crt units: sizes + big-block lens
for f in ["x/r200fix_zip/CRT.TPU", "x/r200fix_zip/CRT.TPP",
          "x/pedt_crt/CRT70.TPU", "x/pedt_crt/CRT70.TPP",
          "x/pedt_crt/CRT55.TPU", "x/newdelay_tpu/NewDelay.TPU",
          "x/rdelay_tpu/RDELAY.TPU"]:
    p = f"{R}/{f}"
    try:
        units = crt_blocks(p)
    except Exception as err:
        print(f"{f}: PARSE-FAIL {err}")
        continue
    if not units:
        print(f"{f}: no Crt unit (expected for NewDelay/RDELAY)")
        continue
    for off, blocks in units:
        print(f"{f} @0x{off:X}: blocks lens={[len(b) for b in blocks]}")
