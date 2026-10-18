import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
from collections import Counter
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
sys.path.insert(0, "probes")
from fingerprint import SHLMAT, RNGCHK
out = dosbox.compile_all("7.0", {"SHLMAT": SHLMAT, "RNGCHK": RNGCHK}, timeout=600)
for name, src in (("SHLMAT", SHLMAT), ("RNGCHK", RNGCHK)):
    exe = out.get(name + ".EXE")
    art, split, sys_seg, _, relocs = analyse(exe)
    code = _verified_code(split, relocs)
    shifts = Counter(o for i in code if i.far_call is not None and i.far_call[0] == sys_seg
                     and i.far_call[1] not in (0x691, 0x5DD, 0x291) for o in [i.far_call[1]])
    print(f"== {name}: non-writeln sys calls:", dict(sorted((f"{k:04X}", v) for k, v in shifts.items())))
    print(f"   body[0]={split.body[0].addr:#x} prologue={[i.text for i in split.prologue]}")
    ditags = Counter()
    for n, i in enumerate(code[:-1]):
        if i.text.startswith("mov di, ") and code[n+1].mnemonic == "lcall" and code[n+1].far_call == (sys_seg, 0x29F):
            ditags[int(i.text.split(", ")[1], 16)] += 1
    if ditags:
        print("   range-check di tags:", dict(sorted(ditags.items())))
    jnos = sum(1 for n, i in enumerate(code[:-1])
               if i.text.startswith("jno") and code[n+1].mnemonic == "lcall" and code[n+1].far_call == (sys_seg, 0x2C7))
    if jnos:
        print("   jno->02C7 pairs:", jnos)
