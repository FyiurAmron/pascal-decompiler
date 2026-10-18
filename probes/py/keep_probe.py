"""Probe (TODO item 5): does TPC keep an uncalled assembler procedure?

The `begin` block calls the pieces nothing else reaches, on the
assumption that TPC would drop an unreferenced procedure.  This checks
whether a declared-but-never-called `assembler;` procedure is emitted
at all, and whether the one-line `asm call P + 1 end;` statement form
compiles (the form a converted main-block call needs).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse
from tpdecomp.disasm import disassemble

K = """program KEEP;
{$S-}
procedure A; assembler;
asm
  mov ax, 1
end;
begin
  Writeln('x');
end.
"""

L = """program CALLL;
{$S-}
procedure Q; assembler;
asm
  nop
  nop
  mov ax, 1234h
end;
begin
  asm call Q + 2 end;
end.
"""

out = dosbox.compile_all("7.0", {"KEEP": K, "CALLL": L}, timeout=600)
for name in ("KEEP", "CALLL"):
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        lines = [ln.strip() for ln in log.splitlines() if "Error" in ln]
        print(f"{name}: REJECTED {lines or log.strip()[:200]}")
        continue
    Path(f"build/tmp/{name}.EXE").write_bytes(exe)
    mz = parse_mz(exe)
    _, split, _, _, relocs = analyse(exe)
    print(f"{name}: file {len(exe)} image {len(mz.image):#x} ip {mz.ip:#x} "
          f"pre-entry {len(split.pre_entry)}")
    for i in disassemble(split.pre_entry, 0, set(relocs)):
        extra = f" -> {i.branch_target:#x}" if i.branch_target is not None else ""
        print(f"   pre {i.addr:#07x} {i.raw.hex():12} {i.text}{extra}")
    for i in split.body[:12]:
        extra = f" -> {i.branch_target:#x}" if i.branch_target is not None else ""
        print(f"   bod {i.addr:#07x} {i.raw.hex():12} {i.text}{extra}")
