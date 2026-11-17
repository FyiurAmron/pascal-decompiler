"""Probe TPC codegen for byte-table shapes (7.01 and 7.0).

Eight raw sites index single bytes at [di+37ADh]
with no shift (see docs/visions/vision_bytetable.md).
Cases compile each observed shape against
`array[0..60] of Byte`:

  BCMPB `if B[I] = 0 ...` (Byte index): widened
       load, no shift, cmp-byte, jcc.
  BCMPW `if B[W] = 0 ...` (Word index): direct load,
       no shift, cmp-byte, jcc.
  BSTOREI `B[W] := 1;`: direct load, no shift,
       store-byte-imm.
  BSTOREV `B[W] := V;` (V: Byte): value load, direct
       index, no shift, store-byte.
  BSTOREZ `B[I] := 0;` (Byte index): widened load,
       no shift, zero store.

Adjust counters (game 0D57/17C6 `add ax, 3E8h` sites,
see docs/visions/vision_bytableadjust.md):

  BCMPWA `if B[W + 1000] = 0 ...`: word load, add-imm,
       mov di,ax, no shift, cmp-byte, jcc.
  BCMPBA `if B[I + 1000] = 0 ...`: widened load,
       add-imm, mov di,ax, no shift, cmp-byte, jcc.
  BSTORWA `B[W + 1000] := 1;`: word load, add-imm,
       mov di,ax, no shift, store-byte-imm.
  BSTORBA `B[I + 1000] := 0;`: widened load, add-imm,
       mov di,ax, no shift, zero store.
  BCMPW12 `if B[W + 1200] = 0 ...`: one folded add or
       two (game 17C6:153/180 spell two adds).

Game references are audited raw bytes from the 13ED
segment (adjust: 0D57/17C6 segments); comparisons
wildcard disp/imm bytes but never opcodes, shift
counts, or jump structure.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/bytetable_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import emu
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

# Audited 13ED-segment bytes (see analysis log 2026-11-13).
GAME = {
    # mov al,[bp-1]; xor ah,ah; mov di,ax; cmp byte
    # [di+37ADh],0; jne-over; jmp-out
    "BCMPB": bytes.fromhex(
        "8a46ff 30e4 8bf8 80bdad3700 7503 e9d900"),
    # mov di,[bp-602h]; cmp byte [di+37ADh],0
    "BCMPW": bytes.fromhex("8bbefef9 80bdad3700"),
    # mov di,[bp-602h]; mov byte [di+37ADh],1
    "BSTOREI": bytes.fromhex("8bbefef9 c685ad3701"),
    # mov ax,[bp-108h]; add ax,1000; mov di,ax; cmp
    # byte [di+37ADh],0; je (0D57 segment)
    "BCMPWA": bytes.fromhex(
        "8b86f8fe 05e803 8bf8 80bdad3700 7463"),
    # mov al,[bp-1]; xor ah,ah; add ax,1000; mov
    # di,ax; mov byte [di+37ADh],0 (17C6 segment)
    "BSTORBA": bytes.fromhex(
        "8a46ff 30e4 05e803 8bf8 c685ad3700"),
}

CASES = {
    "BCMPB": "program BCMPB;\n{$S-}{$R-}\n"
             "var B: array[0..60] of Byte;\n"
             "procedure P;\nvar I: Byte;\n"
             "begin\n  I := 1;\n"
             "  if B[I] = 0 then I := 2;\nend;\n"
             "begin\n  P;\nend.\n",
    "BCMPW": "program BCMPW;\n{$S-}{$R-}\n"
             "var B: array[0..60] of Byte;\n"
             "procedure P;\nvar W: Word;\n"
             "begin\n  W := 1;\n"
             "  if B[W] = 0 then W := 2;\nend;\n"
             "begin\n  P;\nend.\n",
    "BSTOREI": "program BSTOREI;\n{$S-}{$R-}\n"
               "var B: array[0..60] of Byte;\n"
               "procedure P;\nvar W: Word;\n"
               "begin\n  W := 1;\n"
               "  B[W] := 1;\nend;\n"
               "begin\n  P;\nend.\n",
    "BSTOREV": "program BSTOREV;\n{$S-}{$R-}\n"
               "var B: array[0..60] of Byte;\n"
               "procedure P;\nvar W: Word;\nvar V: Byte;\n"
               "begin\n  W := 1;\n  V := 2;\n"
               "  B[W] := V;\nend;\n"
               "begin\n  P;\nend.\n",
    "BSTOREZ": "program BSTOREZ;\n{$S-}{$R-}\n"
               "var B: array[0..60] of Byte;\n"
               "procedure P;\nvar I: Byte;\n"
               "begin\n  I := 1;\n"
               "  B[I] := 0;\nend;\n"
               "begin\n  P;\nend.\n",
    "BCMPWA": "program BCMPWA;\n{$S-}{$R-}\n"
             "var B: array[0..60] of Byte;\n"
             "procedure P;\nvar W: Word;\n"
             "begin\n  W := 1;\n"
             "  if B[W + 1000] = 0 then W := 2;\nend;\n"
             "begin\n  P;\nend.\n",
    "BCMPBA": "program BCMPBA;\n{$S-}{$R-}\n"
             "var B: array[0..60] of Byte;\n"
             "procedure P;\nvar I: Byte;\n"
             "begin\n  I := 1;\n"
             "  if B[I + 1000] = 0 then I := 2;\nend;\n"
             "begin\n  P;\nend.\n",
    "BSTORWA": "program BSTORWA;\n{$S-}{$R-}\n"
              "var B: array[0..60] of Byte;\n"
              "procedure P;\nvar W: Word;\n"
              "begin\n  W := 1;\n"
              "  B[W + 1000] := 1;\nend;\n"
              "begin\n  P;\nend.\n",
    "BSTORBA": "program BSTORBA;\n{$S-}{$R-}\n"
              "var B: array[0..60] of Byte;\n"
              "procedure P;\nvar I: Byte;\n"
              "begin\n  I := 1;\n"
              "  B[I + 1000] := 0;\nend;\n"
              "begin\n  P;\nend.\n",
    "BCMPW12": "program BCMPW12;\n{$S-}{$R-}\n"
              "var B: array[0..60] of Byte;\n"
              "procedure P;\nvar W: Word;\n"
              "begin\n  W := 1;\n"
              "  if B[W + 1200] = 0 then W := 2;\nend;\n"
              "begin\n  P;\nend.\n",
}


def _skeleton(insns):
    """First bytes of each instruction (shape without addresses)."""
    return [i.raw[:2].hex(" ") for i in insns]


def _no_shift_between(insns, load, use):
    """No shl/shift between the index load and its consumer."""
    for i in insns[load + 1:use]:
        if i.raw[:1] in (b"\xd1", b"\xd3", b"\xc1"):
            return False
    return True


def _check_cmp(insns, tag, widened):
    """Widened/direct index, no shift, cmp-byte, jcc."""
    raws = [i.raw for i in insns]
    for n in range(len(raws) - 2):
        if raws[n][:2] != b"\x80\xbd":
            continue
        if widened:
            if n < 3 or raws[n - 3][:1] != b"\x8a" \
                    or raws[n - 2] != b"\x30\xe4" \
                    or raws[n - 1] != b"\x8b\xf8":
                continue
            load = n - 3
        else:
            if n < 1 or raws[n - 1][:1] != b"\x8b":
                continue
            load = n - 1
        if not _no_shift_between(insns, load, n):
            continue
        if raws[n + 1][:1] not in (b"\x74", b"\x75"):
            continue
        window = b"".join(raws[load:n + 2])
        print(f"{tag}: {window.hex(' ')}")
        return
    raise AssertionError((tag, _skeleton(insns)))


def _check_store_imm(insns, tag):
    """Direct index, no shift, store-byte-imm."""
    raws = [i.raw for i in insns]
    for n in range(1, len(raws)):
        if raws[n][:2] != b"\xc6\x85" or raws[n - 1][:1] != b"\x8b":
            continue
        if not _no_shift_between(insns, n - 1, n):
            continue
        window = b"".join(raws[n - 1:n + 1])
        print(f"{tag}: {window.hex(' ')}")
        return
    raise AssertionError((tag, _skeleton(insns)))


def _check_store_var(insns, tag):
    """Value load, direct index, no shift, store-byte."""
    raws = [i.raw for i in insns]
    for n in range(len(raws) - 1):
        if raws[n][:1] != b"\x8b" or raws[n + 1][:1] != b"\x88":
            continue
        if not _no_shift_between(insns, n, n + 1):
            continue
        window = b"".join(raws[n:n + 2])
        print(f"{tag}: {window.hex(' ')}")
        return
    raise AssertionError((tag, _skeleton(insns)))


def _check_store_zero(insns, tag):
    """Widened index, no shift, zero store-byte."""
    raws = [i.raw for i in insns]
    for n in range(3, len(raws)):
        if raws[n - 3][:1] != b"\x8a" \
                or raws[n - 2] != b"\x30\xe4" \
                or raws[n - 1] != b"\x8b\xf8":
            continue
        if raws[n][:2] not in (b"\xc6\x85", b"\x88\x85"):
            continue
        if not _no_shift_between(insns, n - 3, n):
            continue
        window = b"".join(raws[n - 3:n + 1])
        print(f"{tag}: {window.hex(' ')}")
        return
    raise AssertionError((tag, _skeleton(insns)))


def _adjust_run(raws, n):
    """(adds, start) for 1+ `add ax, imm16` ending at n, else None."""
    adds = 0
    m = n
    while m >= 0 and raws[m][:1] == b"\x05" and len(raws[m]) == 3:
        adds += 1
        m -= 1
    if not adds or raws[n + 1] != b"\x8b\xf8":
        return None
    return adds, m + 1


def _check_cmp_adjust(insns, tag, widened):
    """Adjusted index, no shift, cmp-byte, jcc."""
    raws = [i.raw for i in insns]
    for n in range(len(raws) - 2):
        if raws[n][:2] != b"\x80\xbd":
            continue
        if raws[n - 1] != b"\x8b\xf8":
            continue
        got = _adjust_run(raws, n - 2)
        if got is None:
            continue
        adds, start = got
        if widened:
            if start < 2 or raws[start - 2][:1] != b"\x8a" \
                    or raws[start - 1] != b"\x30\xe4":
                continue
            load = start - 2
        else:
            if start < 1 or raws[start - 1][:1] != b"\x8b":
                continue
            load = start - 1
        if not _no_shift_between(insns, load, n):
            continue
        if raws[n + 1][:1] not in (b"\x74", b"\x75"):
            continue
        window = b"".join(raws[load:n + 2])
        print(f"{tag}: adds={adds} {window.hex(' ')}")
        return
    raise AssertionError((tag, _skeleton(insns)))


def _check_store_adjust(insns, tag, widened, zero):
    """Adjusted index, no shift, imm/zero store-byte."""
    raws = [i.raw for i in insns]
    for n in range(len(raws)):
        if zero:
            if raws[n][:2] not in (b"\xc6\x85", b"\x88\x85"):
                continue
        elif raws[n][:2] != b"\xc6\x85":
            continue
        if raws[n - 1] != b"\x8b\xf8":
            continue
        got = _adjust_run(raws, n - 2)
        if got is None:
            continue
        adds, start = got
        if widened:
            if start < 2 or raws[start - 2][:1] != b"\x8a" \
                    or raws[start - 1] != b"\x30\xe4":
                continue
            load = start - 2
        else:
            if start < 1 or raws[start - 1][:1] != b"\x8b":
                continue
            load = start - 1
        if not _no_shift_between(insns, load, n):
            continue
        window = b"".join(raws[load:n + 1])
        print(f"{tag}: adds={adds} {window.hex(' ')}")
        return
    raise AssertionError((tag, _skeleton(insns)))


CHECKS = {"BCMPB": lambda i, t: _check_cmp(i, t, True),
          "BCMPW": lambda i, t: _check_cmp(i, t, False),
          "BSTOREI": _check_store_imm,
          "BSTOREV": _check_store_var,
          "BSTOREZ": _check_store_zero,
          "BCMPWA": lambda i, t: _check_cmp_adjust(i, t, False),
          "BCMPBA": lambda i, t: _check_cmp_adjust(i, t, True),
          "BSTORWA": lambda i, t: _check_store_adjust(i, t, False, False),
          "BSTORBA": lambda i, t: _check_store_adjust(i, t, True, True),
          "BCMPW12": lambda i, t: _check_cmp_adjust(i, t, False)}

for version in ("7.01", "7.0"):
    out = emu.compile_all(version, CASES, timeout=300)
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
print("bytetable: OK")
