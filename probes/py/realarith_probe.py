"""Real arithmetic lowering against the stock System block 34.

Hypothesis: every Real operation compiles to a wrapper call inside
System block 34, with operands moved into the software-FPU
registers by the caller:

    dx:bx:ax  first operand / result
    cx:si:di  second operand

Relative to the block start the wrappers sit at: add 00h, sub 06h,
mul 12h, div 18h, compare 22h, int-to-real 26h, trunc 2Ah. A Real
constant loads as three `mov reg, imm16` instructions (ax/bx/dx
when it opens an expression, cx/si/di when it is the right-hand
operand), six bytes little-endian with the exponent first. A Real
copy is a plain six-byte memory move, no call.

The probe also round-trips the renderer's decimal spelling through
six-byte encodings, so `_real_literal` emits a literal TPC reads
back as the same Real.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/realarith_probe.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import main_segment, parse_mz
from tpdecomp.tpu import parse_tpu
from tpdecomp.unit_reconstruct import _real_literal

SRC = """program RAR;
var G: Real; H: Real; W: Word;
procedure P01(A: Real; B: Real); far;
begin G := A + B; end;
procedure P02(A: Real; B: Real); far;
begin G := A - B; end;
procedure P03(A: Real; B: Real); far;
begin G := A * B; end;
procedure P04(A: Real; B: Real); far;
begin G := A / B; end;
procedure P05(A: Word); far;
begin G := A; end;
procedure P06; far;
begin G := H; end;
procedure P07(A: Real); far;
begin W := Trunc(A); end;
procedure P08(A: Real); far;
begin if A > 0.0 then G := A; end;
procedure P09(A: Real); far;
begin G := A + 1.5; end;
procedure P10(A: Real); far;
begin G := -A; end;
procedure P11; far; begin G := G + 0.01; end;
procedure P12; far; begin G := G + 0.1; end;
procedure P13; far; begin G := G + 1.5; end;
procedure P14; far; begin G := G + 2.0; end;
procedure P15; far; begin G := G + 100.0; end;
procedure P16; far; begin G := G + 2.5; end;
procedure P17; far; begin G := G + 10.0; end;
procedure P18; far; begin G := G + 0.5; end;
procedure P19; far; begin G := G + 0.06; end;
procedure P20; far; begin G := G + 0.15; end;
procedure P21; far; begin G := G + 0.18; end;
procedure P22; far; begin G := G + 0.21; end;
procedure P23; far; begin G := 2.5 * G; end;
procedure P24; far; begin G := 2.0 + G; end;
procedure P25; far; begin G := G + 0.0; end;
begin
  P01(G, H); P02(G, H); P03(G, H); P04(G, H); P05(W); P06;
  P07(G); P08(G); P09(G); P10(G);
  P11; P12; P13; P14; P15; P16; P17; P18; P19; P20; P21; P22;
  P23; P24; P25;
end.
"""

CONSTANTS = {"0.01", "0.1", "1.5", "2.0", "100.0", "2.5", "10.0",
             "0.5", "0.06", "0.15", "0.18", "0.21", "0.0"}

# Block-34 entry offsets relative to the block start (the four
# fingerprinted wrappers are located by byte shape, the rest by
# block-relative arithmetic from them).
WRAPPER_OFFSETS = {"real_mul": 0x12, "real_div": 0x18,
                   "int_to_real": 0x26, "real_trunc": 0x2A}
CALL_OFFSETS = {"real_add": 0x00, "real_sub": 0x06, "real_mul": 0x12,
                "real_div": 0x18, "real_compare": 0x22,
                "int_to_real": 0x26, "real_trunc": 0x2A}


def _masked(code, relocs):
    out = bytearray(code)
    for reloc in relocs:
        for pos in range(reloc.offset, min(reloc.offset + 4, len(out))):
            out[pos] = 0
    return bytes(out)


def _block_starts(segment, unit):
    starts, pos, used = {}, 0, set()
    while pos < len(segment):
        found = None
        for block in unit.blocks:
            if block.index in used or pos + block.size > len(segment):
                continue
            if _masked(segment[pos:pos + block.size], block.relocs) \
                    == _masked(block.code, block.relocs):
                found = block
                break
        if found is None:
            break
        starts[found.index] = pos
        used.add(found.index)
        pos += found.size
    return starts


def _locate(starts, blocks, target):
    for index, off in starts.items():
        if off <= target < off + blocks[index].size:
            return index, target - off
    return None, None


def _run(version):
    out = dosbox.compile_all(version, {"RAR": SRC}, timeout=600)
    exe = out.get("RAR.EXE")
    if exe is None:
        log = out.get("RAR.LOG", b"").decode("latin1", "replace")
        print(version, "REJECTED", log[-400:])
        return False
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    code = bytes(mz.image[lo:hi])
    insns = list(disassemble(code, 0, set()))
    calls = [i for i in insns if i.far_call is not None]
    system_seg = max({i.far_call[0] for i in calls},
                     key=lambda seg: sum(1 for i in calls
                                         if i.far_call[0] == seg))
    bounds = dict(mz.relocation_segment_ranges())
    segment = bytes(mz.image[system_seg * 16:bounds[system_seg] * 16])
    tpl = ROOT / ("tools/tp70/TURBO.TPL" if version == "7.0"
                  else "tools/tp701/TURBO.TPL")
    unit = parse_tpu(tpl.read_bytes())
    starts = _block_starts(segment, unit)
    shapes = shape_offsets(segment)
    found = {}
    for at, shape in shapes.items():
        block, off = _locate(starts, unit.blocks, at)
        if block == 34 and shape.name in WRAPPER_OFFSETS:
            found[shape.name] = off
    print(f"{version}: block-34 wrappers {found}")
    if found != WRAPPER_OFFSETS:
        return False

    # Every block-34 call the ten procedures make, with its offset.
    seen = set()
    for ins in insns:
        if ins.far_call is None or ins.far_call[0] != system_seg:
            continue
        block, off = _locate(starts, unit.blocks, ins.far_call[1])
        if block == 34:
            seen.add(off)
    print(f"{version}: block-34 call offsets {sorted(seen)}")
    if seen != set(CALL_OFFSETS.values()):
        return False

    # P01 (A + B): operands into dx:bx:ax and cx:si:di, add call,
    # then the three-word store to G.
    add_at = None
    for index, ins in enumerate(insns):
        if ins.far_call is None or ins.far_call[0] != system_seg:
            continue
        block, off = _locate(starts, unit.blocks, ins.far_call[1])
        if block == 34 and off == 0x00:
            add_at = index
            break
    if add_at is None:
        return False
    window = [ins.text for ins in insns[add_at - 6:add_at]]
    want = ["mov ax, word ptr [bp + 0xc]",
            "mov bx, word ptr [bp + 0xe]",
            "mov dx, word ptr [bp + 0x10]",
            "mov cx, word ptr [bp + 6]",
            "mov si, word ptr [bp + 8]",
            "mov di, word ptr [bp + 0xa]"]
    print(f"{version}: P01 window {window}")
    if window != want:
        return False
    stores = [ins.text for ins in insns[add_at + 1:add_at + 4]]
    print(f"{version}: P01 stores {stores}")
    matches = [re.fullmatch(r"mov word ptr \[(0x[0-9a-f]+)\], (ax|bx|dx)",
                            text) for text in stores]
    if not all(matches) or [m.group(2) for m in matches] != ["ax", "bx",
                                                             "dx"]:
        return False
    base = int(matches[0].group(1), 16)
    if [int(m.group(1), 16) for m in matches] != [base, base + 2,
                                                  base + 4]:
        return False

    # Constant encodings: three register loads (mov imm16 or a
    # zeroing xor/sub) into ax/bx/dx or cx/si/di.
    def triple(at, regs):
        words, cur = [], at
        for reg in regs:
            if cur + 1 >= len(code):
                return None
            b = code[cur]
            if 0xB8 <= b <= 0xBF and b - 0xB8 == reg:
                if cur + 3 > len(code):
                    return None
                words.append(int.from_bytes(code[cur + 1:cur + 3],
                                            "little"))
                cur += 3
                continue
            if b in (0x29, 0x2B, 0x31, 0x33):
                modrm = code[cur + 1]
                if modrm & 0xC0 == 0xC0 and (modrm >> 3) & 7 == reg \
                        and modrm & 7 == reg:
                    words.append(0)
                    cur += 2
                    continue
            return None
        raw = bytes((words[0] & 0xFF, words[0] >> 8,
                     words[1] & 0xFF, words[1] >> 8,
                     words[2] & 0xFF, words[2] >> 8))
        return raw

    lhs, rhs = set(), set()
    for at in range(len(code)):
        raw = triple(at, (0, 3, 2))
        if raw is not None:
            lhs.add(_real_literal(raw))
        raw = triple(at, (1, 6, 7))
        if raw is not None:
            rhs.add(_real_literal(raw))
    print(f"{version}: left-hand literals {sorted(lhs)}")
    print(f"{version}: right-hand literals {sorted(rhs)}")
    if not CONSTANTS <= lhs | rhs:
        return False
    if not CONSTANTS <= rhs:
        return False
    if not {"2.5", "2.0"} <= lhs:
        return False
    return True


if __name__ == "__main__":
    good = True
    for name in ("7.0", "7.01"):
        good = _run(name) and good
    print("REALARITH-PROBE-OK" if good else "REALARITH-PROBE-FAILED")
    raise SystemExit(0 if good else 1)
