import sys, re
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from probes import DECDD_SRC
for ver in ("7.0", "7.01"):
    out = dosbox.compile_all(ver, {"DECDD": DECDD_SRC}, timeout=600)
    exe = out.get("DECDD.EXE")
    sites = [m.start() for m in re.finditer(rb"\xeb\x04....\x2e\xa1", exe)]
    print(ver, "sites:", [hex(s) for s in sites])
    ebs = [m.start() for m in re.finditer(rb"\xeb\x04", exe)]
    print(ver, "EB04 total:", [hex(s) for s in ebs][:8])

import dosbox as _d
from probes import DECDD_SRC as _S
_o = _d.compile_all("7.01", {"DECDD": _S}, timeout=600)
_e = _o["DECDD.EXE"]
print("7.01 bytes 0x48-0x60:", _e[0x48:0x60].hex())
_o = _d.compile_all("7.0", {"DECDD": _S}, timeout=600)
_e = _o["DECDD.EXE"]
print("7.0  bytes 0x48-0x60:", _e[0x48:0x60].hex())
