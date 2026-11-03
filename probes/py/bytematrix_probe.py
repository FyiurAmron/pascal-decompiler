"""Byte-fed and byte-store lowering matrix (TPC 7.01).

BFZ* pin the plain-Byte feed (`mov al, [B]` plus `xor
ah, ah`): equality against Integer (BFZEQ/BFZNE),
unsigned relationals against Word (BFZGT/BFZLT), and
the signed skip against Integer (BFZGI).
"""
import sys
sys.path.insert(0, ".")
from tpdecomp.dosbox import compile_all
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble, bytefed_cond

HDR = ("program %s;\nvar\n  B: array[0..5] of Byte;\n"
       "  W: Integer;\n  G: Integer;\n")
HDRZ = ("program %s;\nvar\n  B: array[0..5] of Byte;\n"
        "  V: Word;\n  W: Integer;\n  G: Integer;\n")
CASES = {
    "BFEQ": HDR % "BFEQ" + "begin\n  B[2] := 7;\n  W := 9;\n  if ShortInt(B[2]) = W then\n    G := 1;\nend.\n",
    "BFNE": HDR % "BFNE" + "begin\n  B[2] := 7;\n  W := 9;\n  if ShortInt(B[2]) <> W then\n    G := 1;\nend.\n",
    "BFLE": HDR % "BFLE" + "begin\n  B[2] := 7;\n  W := 9;\n  if ShortInt(B[2]) <= W then\n    G := 1;\nend.\n",
    "BSIMM": HDR % "BSIMM" + "begin\n  B[2] := 75;\nend.\n",
    "BSSUB": HDR % "BSSUB" + "begin\n  B[2] := 7;\n  B[2] := B[2] - 10;\nend.\n",
    "BSADD": HDR % "BSADD" + "begin\n  B[2] := 7;\n  B[2] := B[2] + 10;\nend.\n",
    "BSINC": HDR % "BSINC" + "begin\n  B[2] := 7;\n  B[2] := B[2] + 1;\nend.\n",
    "BSDEC": HDR % "BSDEC" + "begin\n  B[2] := 7;\n  B[2] := B[2] - 1;\nend.\n",
    "BSADDW": HDR % "BSADDW" + "begin\n  B[2] := 7;\n  W := 9;\n  W := W + ShortInt(B[2]);\nend.\n",
    "BFZEQ": HDR % "BFZEQ" + "begin\n  B[2] := 7;\n  W := 9;\n  if B[2] = W then\n    G := 1;\nend.\n",
    "BFZNE": HDR % "BFZNE" + "begin\n  B[2] := 7;\n  W := 9;\n  if B[2] <> W then\n    G := 1;\nend.\n",
    "BFZGT": HDRZ % "BFZGT" + "begin\n  B[2] := 7;\n  V := 9;\n  if B[2] > V then\n    G := 1;\nend.\n",
    "BFZLT": HDRZ % "BFZLT" + "begin\n  B[2] := 7;\n  V := 9;\n  if B[2] < V then\n    G := 1;\nend.\n",
    "BFZGI": HDRZ % "BFZGI" + "begin\n  B[2] := 7;\n  W := 9;\n  if B[2] > W then\n    G := 1;\nend.\n",
}

out = compile_all("7.01", CASES, timeout=300)
for name in CASES:
    exe = out.get(name + ".EXE")
    log = out.get(name + ".LOG", b"").decode("latin1")
    errs = [l.strip() for l in log.splitlines() if "rror" in l]
    if not exe:
        print(f"=== {name}: NO EXE {errs[:2]}")
        continue
    insns = disassemble(bytes(parse_mz(exe).image), 0, set())
    print(f"=== {name} ===")
    started, n = False, 0
    for ins in insns:
        r = ins.raw
        hit = (ins.mnemonic == "cmp" and r[:1] in (b"\x3b",)) or \
            (r[:1] == b"\xa0") or (r[:2] == b"\xc6\x06") or \
            (ins.mnemonic in ("cbw", "cwd"))
        if r[:1] == b"\xa0":
            started = True
        if ins.mnemonic == "cmp" and r[:2] == b"\x80\x3e":
            started = True
        if r[:2] == b"\xc6\x06":
            started = True
        if started:
            tgt = f" -> {ins.branch_target:04X}" \
                if ins.branch_target is not None else ""
            print(f"  @{ins.addr:04X} {r.hex():12s} "
                  f"{ins.mnemonic} {ins.op_str}{tgt}")
            n += 1
            if n >= 8:
                break

want = {"BFZEQ": "jne", "BFZNE": "je", "BFZGT": "jbe",
        "BFZLT": "jae", "BFZGI": "jle"}
for name, jcc in want.items():
    exe = out.get(name + ".EXE")
    assert exe is not None, (name, "NO EXE")
    insns = list(disassemble(bytes(parse_mz(exe).image), 0, set()))
    at = next(n for n in range(len(insns))
              if insns[n].raw[:1] == b"\xa0"
              and insns[n + 1].raw == b"\x30\xe4")
    got = bytefed_cond(insns, at)
    assert got is not None and got[0] == "bregz" \
        and got[5] == jcc, (name, got)
    print(f"{name}: xor-ah feed parses bregz/{jcc}")
exe = out.get("BFEQ.EXE")
insns = list(disassemble(bytes(parse_mz(exe).image), 0, set()))
at = next(n for n in range(len(insns))
          if insns[n].raw[:1] == b"\xa0"
          and insns[n + 1].raw == b"\x98")
got = bytefed_cond(insns, at)
assert got is not None and got[0] == "breg", got
print("BFEQ: cbw feed still parses breg")
