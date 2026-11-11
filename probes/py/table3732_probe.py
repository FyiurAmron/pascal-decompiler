"""Probe TPC codegen for 13ED word-table shapes (7.01 and 7.0).

Three BASM residuals index the word table at 3732h
(see docs/visions/vision_table3732.md); two carry
non-canonical mov/sub direction bytes. Cases:

  STORE1 `G[W] := V;` (Word index/value): must emit two
       8B loads, `shl di, 1`, `mov [di+disp], ax`.
  ZERO1 `Inc(B); G[B] := 0;` (Byte index): captures the
       `mov di, ax` direction (game: 8B F8).
  RMW1 `L4 := G[W]; G[W] := G[W] - A0;`: captures the
       `mov dx, ax` (game: 8B D0) and `sub ax, dx`
       (game: 2B C2) directions.
  LONG1 `Str(G[W], S);`: captures the table-read LongInt
       promotion (game: mov+cwd at 0x3161).
  IFBREAK1 `if G[W] = 0 then Break;` in a repeat:
       must emit cmp + jne-over + jmp-out (the
       two-jump conditional exit).
  WHILE1 `while G[W] < 0 do ...;`: must emit cmp +
       jcc-out + body + jmp-back (exits carry a
       back-jump).
  GOTO1 `if G[W] >= 0 then goto L;`: must emit cmp +
       jcc-over + jmp (two jumps, never fused).
  IFNEST1 `if G[W] <> 0 then begin <~100B body> end;`:
       must emit je-DIRECT past the body (TPC
       shortens short nests; a two-jump form there
       is not TPC's).

Game references are audited raw bytes from the 13ED
segment; comparisons wildcard disp/imm bytes but never
opcodes or direction bits.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/table3732_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

# Audited 13ED-segment bytes (see analysis log 2026-11-11).
GAME = {
    # inc b[bp-101h]; mov al,[bp-101h]; xor ah,ah;
    # mov di,ax; shl di,1; xor ax,ax; mov [di+3732h],ax
    "ZERO1": bytes.fromhex(
        "fe86fffe 8a86fffe 30e4 8bf8 d1e7 31c0 89853237"),
    # mov ax,[bp-604h]; mov di,[bp-602h]; shl di,1;
    # mov [di+3732h],ax
    "STORE1": bytes.fromhex("8b86fcf9 8bbefef9 d1e7 89853237"),
    # mov al,[bp+6]; xor ah,ah; mov dx,ax
    "RMW_MOV": bytes.fromhex("8a4606 30e4 8bd0"),
    # mov ax,[di+3732h]; sub ax,dx
    "RMW_SUB": bytes.fromhex("8b853237 2bc2"),
    # mov di,ax; shl di,1; mov ax,[di+3732h]; cwd
    "LONG1": bytes.fromhex("8bf8 d1e7 8b853237 99"),
}

CASES = {
    "STORE1": "program STORE1;\n{$S-}{$R-}\n"
              "var G: array[0..30] of Integer;\n"
              "procedure P;\nvar W, V: Word;\n"
              "begin\n  W := 3;\n  V := 7;\n"
              "  G[W] := V;\nend;\n"
              "begin\n  P;\nend.\n",
    "ZERO1": "program ZERO1;\n{$S-}{$R-}\n"
             "var G: array[0..30] of Integer;\n"
             "procedure P;\nvar B: Byte;\n"
             "begin\n  B := 1;\n  Inc(B);\n"
             "  G[B] := 0;\nend;\n"
             "begin\n  P;\nend.\n",
    "RMW1": "program RMW1;\n{$S-}{$R-}\n"
            "var G: array[0..30] of Integer;\n"
            "procedure P(A0: Byte);\nvar W, L4: Word;\n"
            "begin\n  W := 3;\n"
            "  L4 := G[W];\n"
            "  G[W] := G[W] - A0;\nend;\n"
            "begin\n  P(5);\nend.\n",
    "LONG1": "program LONG1;\n{$S-}{$R-}\n"
             "var G: array[0..30] of Integer;\n"
             "procedure P;\nvar B: Byte;\nvar S: string;\n"
             "begin\n  B := 3;\n"
             "  Str(G[B], S);\nend;\n"
             "begin\n  P;\nend.\n",
    "IFBREAK1": "program IFBREAK1;\n{$S-}{$R-}\n"
                "var G: array[0..30] of Integer;\n"
                "procedure P;\nvar W: Word;\n"
                "begin\n  W := 1;\n"
                "  repeat\n    W := W + 1;\n"
                "    if G[W] = 0 then Break;\n"
                "    G[W] := 1;\n"
                "  until W = 60;\nend;\n"
                "begin\n  P;\nend.\n",
    "WHILE1": "program WHILE1;\n{$S-}{$R-}\n"
              "var G: array[0..30] of Integer;\n"
              "procedure P;\nvar W: Word;\n"
              "begin\n  W := 1;\n"
              "  while G[W] < 0 do\n  begin\n"
              "    G[W] := 0;\n    W := W + 1;\n"
              "  end;\nend;\n"
              "begin\n  P;\nend.\n",
    "GOTO1": "program GOTO1;\n{$S-}{$R-}\n"
             "var G: array[0..30] of Integer;\n"
             "procedure P;\nvar W: Word;\nlabel L;\n"
             "begin\n  W := 1;\n"
             "  if G[W] >= 0 then goto L;\n"
             "  G[W] := 0;\n"
             "  L:\nend;\n"
             "begin\n  P;\nend.\n",
    "IFNEST1": "program IFNEST1;\n{$S-}{$R-}\n"
               "var G: array[0..30] of Integer;\n"
               "procedure P;\nvar W, V: Word;\n"
               "begin\n  W := 1;\n  V := 7;\n"
               "  repeat\n    W := W + 1;\n"
               "    if G[W] <> 0 then begin\n"
               "      G[W] := V;\n      G[W] := V;\n"
               "      G[W] := V;\n      G[W] := V;\n"
               "      G[W] := V;\n      G[W] := V;\n"
               "    end;\n"
               "  until W = 60;\nend;\n"
               "begin\n  P;\nend.\n",
}


def _skeleton(insns):
    """First bytes of each instruction (shape without addresses)."""
    return [i.raw[:2].hex(" ") for i in insns]


def _check_store1(insns, tag):
    """Two 8B loads, shl di,1, indexed word store, adjacent."""
    raws = [i.raw for i in insns]
    for n in range(len(raws) - 3):
        if raws[n][:1] == b"\x8b" and raws[n + 1][:1] == b"\x8b" \
                and raws[n + 2] == b"\xd1\xe7" \
                and raws[n + 3][:2] == b"\x89\x85":
            window = b"".join(raws[n:n + 4])
            print(f"{tag}: {window.hex(' ')}")
            return
    raise AssertionError((tag, _skeleton(insns)))


def _check_zero1(insns, tag):
    """Inc + byte-index zeroing run; report the mov di,ax form."""
    raws = [i.raw for i in insns]
    for n in range(1, len(raws) - 5):
        if raws[n][:1] == b"\x8a" and raws[n + 1] == b"\x30\xe4" \
                and raws[n + 3] == b"\xd1\xe7" \
                and raws[n + 5][:2] == b"\x89\x85":
            window = b"".join(raws[n:n + 6])
            print(f"{tag}: {window.hex(' ')} "
                  f"mov={raws[n + 2].hex(' ')} "
                  f"inc={raws[n - 1].hex(' ')}")
            return
    raise AssertionError((tag, _skeleton(insns)))


def _check_rmw1(insns, tag):
    """RMW run; report the mov dx,ax and sub ax,dx forms."""
    raws = [i.raw for i in insns]
    for n in range(len(raws) - 4):
        if raws[n][:1] == b"\x8b" and raws[n + 1] == b"\xd1\xe7" \
                and raws[n + 2][:2] == b"\x8b\x85" \
                and raws[n + 3][:1] == b"\x89":
            window = b"".join(raws[n:n + 4])
            print(f"{tag}: readrun {window.hex(' ')}")
            break
    else:
        raise AssertionError((tag, _skeleton(insns)))
    for n in range(len(raws) - 2):
        if raws[n][:1] == b"\x8a" and raws[n + 1] == b"\x30\xe4":
            print(f"{tag}: mov dx,ax is {raws[n + 2].hex(' ')}")
            break
    else:
        raise AssertionError((tag, _skeleton(insns)))
    subs = [raws[n + 1].hex(" ") for n in range(len(raws) - 1)
            if raws[n][:2] == b"\x8b\x85"
            and raws[n + 1][:1] in (b"\x2b", b"\x29")]
    assert subs, (tag, _skeleton(insns))
    print(f"{tag}: sub ax,dx is {subs[0]}")


def _check_long1(insns, tag):
    """Table-read LongInt promotion run."""
    raws = [i.raw for i in insns]
    for n in range(len(raws) - 2):
        if raws[n] == b"\xd1\xe7" \
                and raws[n + 1][:2] == b"\x8b\x85" \
                and raws[n + 2] == b"\x99":
            window = b"".join(raws[n:n + 3])
            print(f"{tag}: {window.hex(' ')}")
            return
    raise AssertionError((tag, _skeleton(insns)))


JCC_OVER = ("je", "jne", "jl", "jge", "jle", "jg",
              "jb", "jae", "jbe", "ja")


def _check_two_jump_exit(insns, tag):
    """Indexed cmp + jcc-over + jmp-out, adjacent."""
    for n in range(len(insns) - 3):
        shl, cmp_, jcc, jump = insns[n:n + 4]
        if shl.raw == b"\xd1\xe7" \
                and cmp_.raw[:2] == b"\x83\xbd" \
                and jcc.mnemonic in JCC_OVER \
                and len(jcc.raw) == 2 \
                and jcc.branch_target == jump.end \
                and jump.mnemonic == "jmp" \
                and jump.branch_target is not None:
            window = b"".join(i.raw for i in insns[n:n + 4])
            print(f"{tag}: {window.hex(' ')} ({jcc.mnemonic})")
            return
    raise AssertionError((tag, _skeleton(insns)))


def _check_while1(insns, tag):
    """Indexed cmp + jcc-out plus a looping back-jump."""
    exits = [i for i in insns
             if i.mnemonic in ("je", "jne", "jge", "jl")
             and i.branch_target is not None
             and i.branch_target > i.addr]
    backs = [i for i in insns
             if i.mnemonic == "jmp" and i.branch_target is not None
             and i.branch_target < i.addr]
    assert exits and backs, (tag, _skeleton(insns))
    print(f"{tag}: jcc-out at {exits[0].addr:#x}, "
          f"back-jump at {backs[0].addr:#x}")


def _check_ifnest1(insns, tag):
    """Short if-nest: je-DIRECT past the body, no jmp."""
    for n in range(len(insns) - 1):
        cmp_, jcc = insns[n:n + 2]
        if cmp_.raw[:2] == b"\x83\xbd" and jcc.raw[:1] == b"\x74" \
                and len(jcc.raw) == 2 \
                and jcc.branch_target is not None \
                and jcc.branch_target - jcc.end > 10:
            window = b"".join(i.raw for i in insns[n:n + 2])
            print(f"{tag}: {window.hex(' ')} "
                  f"-> +{jcc.branch_target - jcc.end}")
            return
    raise AssertionError((tag, _skeleton(insns)))


CHECKS = {"STORE1": _check_store1, "ZERO1": _check_zero1,
          "RMW1": _check_rmw1, "LONG1": _check_long1,
          "IFBREAK1": _check_two_jump_exit,
          "WHILE1": _check_while1, "GOTO1": _check_two_jump_exit,
          "IFNEST1": _check_ifnest1}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=300)
    for name in CASES:
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-500:])
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
        insns = list(disassemble(seg, 0, relocs))
        CHECKS[name](insns, f"{version} {name}")
print("table3732: OK")
