"""Probe: which `aam`/`aad` operand forms does TPC 7.0 accept?

The BOMBKI relist died with Error 155 on `aam 0FEh` while the original
listing's `aam 12h` compiles in the bundle, so the accepted operand set
needs measuring, along with byte-identity against the raw opcodes.
"""
import hashlib
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox

BODY = ("program %s;\nprocedure P; assembler;\nasm\n%s\nret\n"
        "end;\nbegin\nP;\nend.\n")
variants = {
    "AAMN": BODY % ("AAMN", "aam"),
    "AAMNDB": BODY % ("AAMNDB", "db 0D4h, 0Ah"),
    "AAM12": BODY % ("AAM12", "aam 12h"),
    "AAM12DB": BODY % ("AAM12DB", "db 0D4h, 12h"),
    "AAMFE": BODY % ("AAMFE", "aam 0FEh"),
    "AAMDB": BODY % ("AAMDB", "db 0D4h, 0FEh"),
    "AADFE": BODY % ("AADFE", "aad 0FEh"),
    "AADDB": BODY % ("AADDB", "db 0D5h, 0FEh"),
}
out = dosbox.compile_all("7.0", variants, timeout=600)
for name in variants:
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        err = next((line.strip() for line in log.splitlines() if "Error" in line),
                   "(no Error line)")
        print(f"{name}: REJECTED  {err}")
    else:
        print(f"{name}: OK  {hashlib.sha256(exe).hexdigest()[:16]}")
for a, b in (("AAMN", "AAMNDB"), ("AAM12", "AAM12DB"),
             ("AAMFE", "AAMDB"), ("AADFE", "AADDB")):
    ea, eb = out.get(f"{a}.EXE"), out.get(f"{b}.EXE")
    if ea is not None and eb is not None:
        print(f"{a} vs {b}: {'BYTE-IDENTICAL' if ea == eb else 'DIFFER'}")
