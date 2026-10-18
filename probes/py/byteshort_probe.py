"""Byte vs ShortInt lowering dump (TPC 7.01): full sequences."""
import sys
sys.path.insert(0, ".")
from tpdecomp.dosbox import compile_all
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

CASES = {
    "SLE60": "program SLE60;\nvar\n  S: array[0..5] of ShortInt;\n  G: Integer;\nbegin\n  S[0] := 1;\n  if S[0] <= 60 then\n    G := 1;\nend.\n",
    "SORLE": "program SORLE;\nvar\n  S: array[0..5] of ShortInt;\n  G: Integer;\nbegin\n  S[0] := 1;\n  S[1] := 2;\n  if (S[0] <= 60) or (S[1] <= 60) then\n    G := 1;\nend.\n",
    "SGOTO": "program SGOTO;\nlabel L1;\nvar\n  S: array[0..5] of ShortInt;\n  G: Integer;\nbegin\n  S[0] := 1;\n  S[1] := 2;\n  if (S[0] <= 60) or (S[1] <= 60) then\n    goto L1;\n  G := 2;\nL1:\n  G := 3;\nend.\n",
    "GOTOR": "program GOTOR;\nlabel L1;\nvar\n  B: array[0..5] of Byte;\n  G: Integer;\nbegin\n  B[0] := 1;\n  B[1] := 2;\n  if (B[0] <= 60) or (B[1] <= 60) then\n    goto L1;\n  G := 2;\nL1:\n  G := 3;\nend.\n",
}

out = compile_all("7.01", CASES, timeout=300)
for name in CASES:
    exe = out.get(name + ".EXE")
    log = out.get(name + ".LOG", b"").decode("latin1")
    errs = [l.strip() for l in log.splitlines() if "rror" in l]
    if not exe:
        print(f"=== {name}: NO EXE {errs[:2]}")
        continue
    mz = parse_mz(exe)
    img = bytes(mz.image)
    insns = disassemble(img, 0, set())
    print(f"=== {name} ===")
    started = False
    count = 0
    for i, ins in enumerate(insns):
        if ins.mnemonic == "cmp" and ins.raw[:2] == b"\x80\x3e":
            started = True
        if started:
            tgt = f" -> {ins.branch_target:04X}" if ins.branch_target is not None else ""
            print(f"  @{ins.addr:04X} {ins.raw.hex():10s} {ins.mnemonic} {ins.op_str}{tgt}")
            count += 1
            if count >= 14:
                break
