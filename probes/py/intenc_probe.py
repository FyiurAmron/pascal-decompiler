"""Probe: which opcode does TPC emit for `int 1` versus `db 0F1h`?

`int 1` compiles but its EXE differs from the raw-byte form, so the
spelling cannot stand in for opcode F1 in a byte-exact listing.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox

BODY = ("program %s;\nprocedure P; assembler;\nasm\n%s\nret\n"
        "end;\nbegin\nP;\nend.\n")
variants = {
    "INTSPC": BODY % ("INTSPC", "int 1"),
    "INTDB": BODY % ("INTDB", "db 0F1h"),
    "XLAT": BODY % ("XLAT", "xlat"),
    "XLATDB": BODY % ("XLATDB", "db 0D7h"),
}
out = dosbox.compile_all("7.0", variants, timeout=300)
for name, exe in sorted(out.items()):
    if not name.endswith(".EXE"):
        continue
    print(f"{name}: len={len(exe)} has_F1={exe.count(bytes([0xF1]))} "
          f"has_CD01={exe.count(b'\\xcd\\x01')} has_D7={exe.count(bytes([0xD7]))} "
          f"has_CD02={exe.count(b'\\xcd\\x02')}")
