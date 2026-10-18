import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from probes import SHLMAT_SRC
def build(ver):
    return dosbox.compile_all(ver, {"SHLMAT": SHLMAT_SRC}, timeout=600)["SHLMAT.EXE"]
def norm(exe):
    m = parse_mz(exe)
    b = bytearray(m.image)
    for s in m.reloc_linear():
        if 0 <= s < len(b) - 1:
            b[s] = b[s+1] = 0
    i = 0
    while i < len(b) - 4:
        if b[i] == 0x9A:
            for k in range(1, 5):
                b[i+k] = 0
            i += 5
        else:
            i += 1
    ranges = m.relocation_segment_ranges()
    main_end = min(e for _, e in ranges[1:]) * 16 if len(ranges) > 1 else len(b)
    sys_rng = [(s * 16, e * 16) for s, e in ranges[1:]]
    return bytes(b), main_end, sys_rng
a, aend, _ = norm(build("7.0"))
b, bend, sysrng = norm(build("7.01"))
print("main ends:", hex(aend), hex(bend))
i = j = 0
in_sys = lambda x: any(s <= x < e for s, e in sysrng)
ndiff = nsys = 0
first_user = None
while i < len(a) and j < len(b):
    if a[i] == b[j]:
        i += 1; j += 1; continue
    found = None
    for di in range(0, 64):
        for dj in range(0, 64):
            if a[i+di:i+di+12] == b[j+dj:j+dj+12]:
                found = (di, dj); break
        if found: break
    if found is None:
        print("no resync"); break
    di, dj = found
    region = "SYS" if in_sys(j) else ("USER" if j < bend else "DATA")
    if region == "USER" and first_user is None and (di or dj):
        first_user = (i, j, a[i:i+di].hex(), b[j:j+dj].hex())
    if region == "SYS":
        nsys += 1
    else:
        ndiff += 1
    i += di or 1; j += dj or 1
print("non-sys diff events:", ndiff, "sys-region events:", nsys)
print("first USER event:", first_user)
