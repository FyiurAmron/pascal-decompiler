"""Word goto-if lowering (TPC 7.01): `if W <= C then goto L` shape."""
import sys
sys.path.insert(0, ".")
from tpdecomp.dosbox import compile_all
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

WG = ("program WG;\nlabel L1;\nvar\n  W: array[0..5] of Word;\n"
      "  G: Integer;\nbegin\n"
      "  G := 0;\nL1:\n  W[0] := 1;\n  W[1] := 2;\n"
      "  if W[0] <= 32 then\n    goto L1;\n"
      "  if W[1] <= 32 then\n    goto L1;\n"
      "  G := 2;\nend.\n")

out = compile_all("7.01", {"WG": WG}, timeout=300)
exe = out.get("WG.EXE")
log = out.get("WG.LOG", b"").decode("latin1")
print("errs:", [l.strip() for l in log.splitlines() if "rror" in l][:2])
insns = disassemble(bytes(parse_mz(exe).image), 0, set())
started = False
n = 0
for ins in insns:
    if ins.mnemonic == "cmp" and ins.raw[:2] == b"\x83\x3e":
        started = True
    if started:
        tgt = f" -> {ins.branch_target:04X}" \
            if ins.branch_target is not None else ""
        print(f"  @{ins.addr:04X} {ins.raw.hex():12s} "
              f"{ins.mnemonic} {ins.op_str}{tgt}")
        n += 1
        if n >= 8:
            break
