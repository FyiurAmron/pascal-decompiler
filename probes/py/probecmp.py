import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from probes import RNGCHK_SRC, SHLMAT_SRC
import hashlib

def build(version):
    out = dosbox.compile_all(version, {"SHLMAT": SHLMAT_SRC, "RNGCHK": RNGCHK_SRC}, timeout=600)
    return {k: out[k + ".EXE"] for k in ("SHLMAT", "RNGCHK")}

def norm_user_code(exe):
    """Image bytes with every far-call instruction (9A + off16 + seg16)
    and every other relocated word masked out; returns (masked, main_range)."""
    mz = parse_mz(exe)
    buf = bytearray(mz.image)
    for site in mz.reloc_linear():
        if 0 <= site < len(buf) - 1:
            buf[site] = buf[site + 1] = 0
    # mask far-call offset words too (helper selection, not codegen)
    i = 0
    masked_calls = 0
    while i < len(buf) - 4:
        if buf[i] == 0x9A:
            buf[i+1] = buf[i+2] = 0
            masked_calls += 1
            i += 5
        else:
            i += 1
    # user code lives in the main segment: up to the first non-main range
    ranges = mz.relocation_segment_ranges()
    end = min(e for _, e in ranges[1:]) * 16 if len(ranges) > 1 else len(buf)
    return bytes(buf[:end]), masked_calls

results = {}
for ver in ("7.0", "7.01"):
    exes = build(ver)
    for name, exe in exes.items():
        normed, ncalls = norm_user_code(exe)
        results[(ver, name)] = (hashlib.sha256(normed).hexdigest()[:16], len(normed), ncalls)
        print(ver, name, "norm-sha", results[(ver, name)][0], "bytes", len(normed), "farcalls", ncalls)
for name in ("SHLMAT", "RNGCHK"):
    a, b = results[("7.0", name)], results[("7.01", name)]
    print(name, "IDENTICAL" if a[0] == b[0] else f"DIFFER (lengths {a[1]} vs {b[1]})")

import dosbox as _d
from probes import SHLMAT_SRC as _S
def _rebuild(ver):
    return _d.compile_all(ver, {"SHLMAT": _S}, timeout=600)["SHLMAT.EXE"]
e70 = _rebuild("7.0")
e701 = _rebuild("7.01")
from tpdecomp.mz import parse_mz as _mz
m70, m701 = _mz(e70), _mz(e701)
print("sizes:", len(e70), len(e701), "ips:", hex(m70.ip), hex(m701.ip))
# normalized compare with skew tracking
def _norm(exe):
    m = _mz(exe)
    b = bytearray(m.image)
    for s in m.reloc_linear():
        if 0 <= s < len(b) - 1:
            b[s] = b[s+1] = 0
    return bytes(b)
a, b = _norm(e70), _norm(e701)
i = j = 0
shown = 0
while i < len(a) and j < len(b) and shown < 6:
    if a[i] == b[j]:
        i += 1; j += 1; continue
    # resync
    found = None
    for di in range(0, 32):
        for dj in range(0, 32):
            if a[i+di:i+di+8] == b[j+dj:j+dj+8]:
                found = (di, dj); break
        if found: break
    print(f"divergence at 7.0[{i:#x}] 7.01[{j:#x}]: 7.0={a[i:i+16].hex()} 7.01={b[j:j+16].hex()} resync+({found})")
    shown += 1
    if found:
        i += found[0]; j += found[1]
    else:
        break
