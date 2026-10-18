"""Probe: where is TPC's accepted operand boundary for `aam`/`aad`?

`aam 12h` assembles byte-identically, `aam 0FEh` is Error 155. This
separates a signed-byte range limit from a decimal-vs-hex parsing quirk,
so the emitter can pick text or db per byte.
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
    "AAM7F": BODY % ("AAM7F", "aam 7Fh"),
    "AAM80": BODY % ("AAM80", "aam 80h"),
    "AAM127": BODY % ("AAM127", "aam 127"),
    "AAM128": BODY % ("AAM128", "aam 128"),
    "AAM254": BODY % ("AAM254", "aam 254"),
    "AAM7FDB": BODY % ("AAM7FDB", "db 0D4h, 7Fh"),
    "AAM80DB": BODY % ("AAM80DB", "db 0D4h, 80h"),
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
for a, b in (("AAM7F", "AAM7FDB"), ("AAM80", "AAM80DB")):
    ea, eb = out.get(f"{a}.EXE"), out.get(f"{b}.EXE")
    if ea is not None and eb is not None:
        print(f"{a} vs {b}: {'BYTE-IDENTICAL' if ea == eb else 'DIFFER'}")
