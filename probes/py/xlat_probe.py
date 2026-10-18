"""Probe: TPC spellings for the Capstone-only mnemonics xlatb / int1.

The relist round trip emits `xlatb` (opcode D7) and `int1` (opcode F1),
which TPC rejects with Error 5; this measures which spellings assemble
and whether they reproduce the original opcode byte-for-byte.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox

BODY = ("program %s;\nprocedure P; assembler;\nasm\n%s\nret\n"
        "end;\nbegin\nP;\nend.\n")
variants = {
    "XLAT": BODY % ("XLAT", "xlat"),
    "XLATDB": BODY % ("XLATDB", "db 0D7h"),
    "XLATB": BODY % ("XLATB", "xlatb"),
    "INT1": BODY % ("INT1", "int1"),
    "INTSPC": BODY % ("INTSPC", "int 1"),
    "INTDB": BODY % ("INTDB", "db 0F1h"),
}
out = dosbox.compile_all("7.0", variants, timeout=300)
for name in variants:
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        err = next((line for line in log.splitlines()
                    if "Error" in line), "(no Error line)")
        print(f"{name}: REJECTED  {err.strip()}")
    else:
        print(f"{name}: OK  sha256={__import__('hashlib').sha256(exe).hexdigest()[:16]}")

for a, b in (("XLAT", "XLATDB"), ("INTSPC", "INTDB")):
    ea, eb = out.get(f"{a}.EXE"), out.get(f"{b}.EXE")
    if ea is not None and eb is not None:
        print(f"{a} vs {b}: {'BYTE-IDENTICAL' if ea == eb else 'DIFFER'}")
