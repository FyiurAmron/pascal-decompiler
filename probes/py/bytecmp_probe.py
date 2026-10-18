"""Byte-compare codegen matrix (TPC 7.01): relations, big imms, or, goto."""
import sys
sys.path.insert(0, ".")
from tpdecomp.dosbox import compile_all
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

HDR = "program %s;\nvar\n  B: array[0..5] of Byte;\n  G: Integer;\n"
TAIL = "end.\n"

CASES = {
    "LE60": HDR % "LE60" + "begin\n  B[0] := 1;\n  if B[0] <= 60 then\n    G := 1;\n" + TAIL,
    "EQ60": HDR % "EQ60" + "begin\n  B[0] := 1;\n  if B[0] = 60 then\n    G := 1;\n" + TAIL,
    "NE60": HDR % "NE60" + "begin\n  B[0] := 1;\n  if B[0] <> 60 then\n    G := 1;\n" + TAIL,
    "LT60": HDR % "LT60" + "begin\n  B[0] := 1;\n  if B[0] < 60 then\n    G := 1;\n" + TAIL,
    "GT60": HDR % "GT60" + "begin\n  B[0] := 1;\n  if B[0] > 60 then\n    G := 1;\n" + TAIL,
    "GE60": HDR % "GE60" + "begin\n  B[0] := 1;\n  if B[0] >= 60 then\n    G := 1;\n" + TAIL,
    "LE246": HDR % "LE246" + "begin\n  B[0] := 1;\n  if B[0] <= 246 then\n    G := 1;\n" + TAIL,
    "EQ131": HDR % "EQ131" + "begin\n  B[0] := 1;\n  if B[0] = 131 then\n    G := 1;\n" + TAIL,
    "ORLE": HDR % "ORLE" + "begin\n  B[0] := 1;\n  B[1] := 2;\n  if (B[0] <= 60) or (B[1] <= 60) then\n    G := 1;\n" + TAIL,
    "GOTOLE": "program GOTOLE;\nlabel L1;\nvar\n  B: array[0..5] of Byte;\n  G: Integer;\nbegin\n  B[0] := 1;\n  if B[0] <= 60 then\n    goto L1;\n  G := 2;\nL1:\n  G := 3;\n" + TAIL,
    "GOTOR": "program GOTOR;\nlabel L1;\nvar\n  B: array[0..5] of Byte;\n  G: Integer;\nbegin\n  B[0] := 1;\n  B[1] := 2;\n  if (B[0] <= 60) or (B[1] <= 60) then\n    goto L1;\n  G := 2;\nL1:\n  G := 3;\n" + TAIL,
}

out = compile_all("7.01", CASES, timeout=300)
for name in CASES:
    exe = out.get(name + ".EXE")
    log = out.get(name + ".LOG", b"").decode("latin1")
    errs = [l.strip() for l in log.splitlines() if "rror" in l]
    if not exe:
        print(f"{name}: NO EXE errors={errs[:2] or None}")
        continue
    mz = parse_mz(exe)
    img = bytes(mz.image)
    insns = disassemble(img, 0, set())
    print(f"=== {name} ===")
    shown = 0
    for i, ins in enumerate(insns):
        if ins.mnemonic == "cmp" and ins.raw[:2] == b"\x80\x3e":
            nxt = insns[i + 1] if i + 1 < len(insns) else None
            if nxt is not None:
                print(f"  cmp [{ins.raw[2:4].hex()}]0216?,{ins.raw[4]} ; "
                      f"{nxt.mnemonic} tgt_off={nxt.branch_target} "
                      f"raw={ins.raw.hex()}/{nxt.raw.hex()}")
                shown += 1
    if not shown:
        print("  (no 80 3E found)")
