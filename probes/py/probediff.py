import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from probes import SHLMAT_SRC
def build(ver):
    return dosbox.compile_all(ver, {"SHLMAT": SHLMAT_SRC}, timeout=600)["SHLMAT.EXE"]
def norm(exe):
    from tpdecomp.mz import parse_mz as mz
    m = mz(exe)
    b = bytearray(m.image)
    for s in m.reloc_linear():
        if 0 <= s < len(b) - 1:
            b[s] = b[s+1] = 0
    return bytes(b)
a, b = norm(build("7.0")), norm(build("7.01"))
i = j = 0
nev = 0
while i < len(a) and j < len(b):
    if a[i] == b[j]:
        i += 1; j += 1; continue
    found = None
    for di in range(0, 40):
        for dj in range(0, 40):
            if a[i+di:i+di+10] == b[j+dj:j+dj+10]:
                found = (di, dj); break
        if found: break
    if found is None:
        print("no resync"); break
    di, dj = found
    print(f"7.0[{i:#x}] 7.01[{j:#x}] +({di},{dj}) 7.0={a[i:i+di].hex() or '-'} 7.01={b[j:j+dj].hex() or '-'}")
    nev += 1
    i += di or 1; j += dj or 1
    if nev > 30:
        break
print("tail lengths:", len(a) - i, len(b) - j)
