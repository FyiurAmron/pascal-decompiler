"""Probe 7.01 Pascal far-call lowering, cross-unit and same-unit.

Main calls a used unit's procedures two ways: Pascal `P;`
vs inline `call Q`. If both emit the identical far transfer
(`9A` + exact offset + segment fixup), main's asm unit-entry
calls could spell Pascal (stage 9); else they stay bytes.

The second measurement covers a unit procedure calling
another far procedure of the same unit. TPC lowers it to the
manual far-call idiom `push cs; call rel16` (four bytes, a
near relocation) rather than `9A`, which is why a BASM copy
of that site keeps the bytes exact but leaves the callee
unreferenced - TPC's linker then drops the procedure (game
0D57's P4D1E, reached from 0D57:2800).

The third measurement pins that drop: an interface procedure
the program never calls is absent from the linked EXE, and
present once the program calls it. No compiler directive
(`{$Y-}`, `{$Y+}`, `{$L-}`) in the unit keeps it, so only a
code reference does.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.tpu import parse_tpu
from tpdecomp.disasm import disassemble

UNIT = ("unit UU;\ninterface\nprocedure P;\nprocedure Q;\n"
        "implementation\nprocedure P;\nbegin\nend;\n"
        "procedure Q;\nbegin\nend;\nbegin\nend.\n")
MAIN = ("program M;\nuses UU;\nbegin\n  P;\n  asm\n    call Q\n  end;\nend.\n")

out = dosbox.compile_all("7.01", {"UU": UNIT, "M": MAIN}, timeout=600)
exe = out.get("M.EXE")
if exe is None:
    print("REJECTED", out.get("M.LOG", b"").decode("latin1", "replace")[-400:])
    raise SystemExit(1)
Path("build/tmp/FARCALL.EXE").write_bytes(exe)
img = parse_mz(exe).image
for ins in disassemble(img, 0, set()):
    if ins.mnemonic in ("call", "lcall") and ins.far_call is not None:
        print(f"  @{ins.addr:04X} {ins.raw.hex(' '):16s} {ins.text}")

UNIT2 = ("unit SS;\ninterface\nprocedure Caller(X: Word);\n"
         "procedure Callee(X: Word);\n"
         "implementation\nprocedure Callee(X: Word);\n"
         "begin X := X + 1; end;\n"
         "procedure Caller(X: Word);\n"
         "begin Callee(X); end;\nend.\n")
MAIN2 = "program M2;\nuses SS;\nbegin\nCaller(1);\nend.\n"
out2 = dosbox.compile_all("7.01", {"SS": UNIT2, "M2": MAIN2}, timeout=600)
tpu = out2.get("SS.TPU")
if tpu is None:
    print("REJECTED", out2.get("SS.LOG", b"").decode("latin1", "replace")[-400:])
    raise SystemExit(1)
Path("build/tmp/SAMESEG.TPU").write_bytes(tpu)
unit = parse_tpu(tpu)
for proc in unit.procs:
    block = unit.block_of(proc)
    if block is None:
        continue
    print(f"  {proc.name:8s} {block.code.hex(' ')}")

UNIT3 = ("unit DROPU;\ninterface\nprocedure Called;\n"
         "procedure Uncalled;\nimplementation\n"
         "procedure Called;\nvar L: Word;\nbegin L := 1; end;\n"
         "procedure Uncalled;\nvar A: array[0..9] of Byte;\n"
         "begin A[0] := 2; end;\nend.\n")
KEY_CALLED = b"\x55\x89\xe5\xb8\x02\x00"    # frame 102h
KEY_UNCALLED = b"\x55\x89\xe5\xb8\x0a\x00"  # frame 10Ah
for index, body in enumerate(
        ("program DROP1;\nuses DROPU;\nbegin\nCalled;\nend.\n",
         "program DROP2;\nuses DROPU;\nbegin\n"
         "Called; Uncalled;\nend.\n"), start=1):
    stem = f"DROP{index}"
    out3 = dosbox.compile_all("7.01",
                              {"DROPU": UNIT3, stem: body},
                              timeout=600)
    exe = out3.get(f"{stem}.EXE")
    if exe is None:
        print("REJECTED", out3.get(f"{stem}.LOG", b"")
              .decode("latin1", "replace")[-400:])
        raise SystemExit(1)
    print(f"  {stem}: called={KEY_CALLED in exe} "
          f"uncalled={KEY_UNCALLED in exe}")

# Fourth measurement: no compiler directive keeps the
# unreferenced interface procedure alive. Each variant prefixes
# the unit (and, for index 0, the program) with the directive
# and re-checks the frame key of the still-uncalled procedure.
UNIT4 = ("unit DROPU;\ninterface\nprocedure Called;\n"
         "procedure Uncalled;\nimplementation\n"
         "procedure Called;\nvar L: Word;\nbegin L := 1; end;\n"
         "procedure Uncalled;\nvar A: array[0..9] of Byte;\n"
         "begin A[0] := 2; end;\nend.\n")
for index, directive in enumerate(("", "{$Y-}", "{$Y+}", "{$L-}")):
    stem = f"DROPD{index}"
    unit_body = UNIT4.replace("unit DROPU;",
                              "unit DROPU;\n" + directive, 1)
    prog_body = (f"program {stem};\nuses DROPU;\n"
                 f"begin\nCalled;\nend.\n")
    out4 = dosbox.compile_all("7.01",
                              {"DROPU": unit_body, stem: prog_body},
                              timeout=600)
    exe = out4.get(f"{stem}.EXE")
    kept = exe is not None and KEY_UNCALLED in exe
    print(f"  {stem:8s} {directive:8s} kept={kept}")

# Fifth measurement: the spelling of a BASM call to a unit
# procedure decides its size. The procedure is declared `far` in
# the interface, so an unqualified `call Callee` assembles as a
# 5-byte `9A far` transfer, while `call near ptr Callee`
# assembles as a 3-byte `E8 rel16` self-relative call - the form
# the manual-far idiom carries (`push cs; call rel16`). Both keep
# the callee through the link; only the near form preserves the
# byte count.
UNIT5 = ("unit CALSP;\ninterface\nprocedure Caller;\n"
         "procedure Callee; far;\nimplementation\n"
         "procedure Callee;\nvar A: array[0..9] of Byte;\n"
         "begin A[0] := 2; end;\n"
         "procedure Caller;\nvar B: array[0..3] of Byte;\n"
         "begin\n  B[0] := 1;\n  asm\n    CALL\n  end;\nend;\nend.\n")
for tag, stem, call in (("PLAIN", "P5A", "call Callee"),
                         ("NEARPTR", "P5B", "call near ptr Callee")):
    unit5 = UNIT5.replace("CALL", call)
    out5 = dosbox.compile_all(
        "7.01",
        {"CALSP": unit5,
         stem: "program " + stem + ";\nuses CALSP;\n"
               "begin\nCaller;\nend.\n"},
        timeout=600)
    exe5 = out5.get(stem + ".EXE")
    if exe5 is None:
        print("  " + tag + " REJECTED",
              out5.get("CALSP.LOG", b"").decode("latin1", "replace")[-200:])
        raise SystemExit(1)
    # The unit segment holds the Callee frame-0Ah prologue with
    # its stack-check lcall; the Caller is the frame-4 prologue
    # after it, and the asm call follows B[0] := 1 (C6 46 FC 01).
    image = parse_mz(exe5).image
    callee_at = image.find(bytes.fromhex("5589e5b80a009a"))
    assert callee_at >= 0, tag
    caller_at = image.find(bytes.fromhex("5589e5b80400"), callee_at)
    assert caller_at >= 0, tag
    call_at = image.find(bytes.fromhex("c646fc01"), caller_at) + 4
    raw = image[call_at:call_at + 5]
    base = (callee_at // 16) * 16
    rel = int.from_bytes(raw[1:3], "little", signed=True)
    target = (call_at + 3) - base + rel if raw[0] == 0xE8 else None
    print(f"  {tag:8s} {call:24s} bytes={raw.hex(' ')} "
          f"target={target}")
print("FARCALL-PROBE-OK")
