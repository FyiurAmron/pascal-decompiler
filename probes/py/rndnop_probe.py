"""Nop-padded Random combines (TP 7.01).

Game OTCHLAN 0D57:4857 holds `call Random ; mov dx, ax ;
mov al, [L] ; xor ah, ah ; nop ; nop ; mov [L], al`, and
0D57:49EF holds `call Random ; xor dx, dx ; mov cx, ax ;
mov bx, dx ; mov ax, [X] ; cwd ; nop x4 ; mov [X], ax`.
The hypothesis is that TPC emits a 2-byte combine there
(`add ax, dx` for the first, `add/sub ax, cx ; adc/sbb dx, bx`
for the second) and the game binary carries a post-compile
patch (confirmed: the cracked copy NOPped the original's
combine cores). N1-N4 compile the candidate sources over
globals; F1-F6 the frame-local forms the game sites use
(Byte/Integer add/sub plus Word controls, which stay
word-form). Every case asserts its opcode skeleton past
the Random call (displacements masked, load/store depths
cross-checked); the frame cases run under 7.01 and 7.0
to rule out version skew in the non-canonical parks.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/rndnop_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

CASES = {
    "N1": "    B := B + Random(15);\n",
    "N2": "    B := B - Random(15);\n",
    "N3": "    X := X + Random(15);\n",
    "N4": "    X := X - Random(15);\n",
}

TEMPLATE = """program %s;
var G: Word; B: Byte; X: Integer;
begin
%s  G := X;
end.
"""

FCASES = {
    "F1": ("B", "Byte", "B := B + Random(15);"),
    "F2": ("B", "Byte", "B := B - Random(15);"),
    "F3": ("X", "Integer", "X := X + Random(15);"),
    "F4": ("X", "Integer", "X := X - Random(15);"),
    "F5": ("W", "Word", "W := W + Random(15);"),
    "F6": ("W", "Word", "W := W - Random(15);"),
}

FTEMPLATE = """program %s;
procedure P;
var %s: %s;
begin
  %s
end;
begin
  P;
end.
"""

# Expected tails past the Random call, per case: exact raw
# bytes, with "DD" wildcards for displacement bytes (load and
# store depths must match). N-cases address globals, F-cases
# frame locals (disp8 or disp16 by depth).
TAILS = {
    "N1": ["8bd0", "a0DDDD", "30e4", "03c2", "a2DDDD"],
    "N2": ["8bd0", "a0DDDD", "30e4", "2bc2", "a2DDDD"],
    "N3": ["31d2", "8bc8", "8bda", "a1DDDD", "99", "03c1",
           "13d3", "a3DDDD"],
    "N4": ["31d2", "8bc8", "8bda", "a1DDDD", "99", "2bc1",
           "1bd3", "a3DDDD"],
    "F1": ["8bd0", "8aDD", "30e4", "03c2", "88DD"],
    "F2": ["8bd0", "8aDD", "30e4", "2bc2", "88DD"],
    "F3": ["31d2", "8bc8", "8bda", "8bDD", "99", "03c1",
           "13d3", "89DD"],
    "F4": ["31d2", "8bc8", "8bda", "8bDD", "99", "2bc1",
           "1bd3", "89DD"],
}


def match_tail(insns, expect):
    """True when insns match the tail skeleton, disps masked.

    A "DD" pair matches any byte; the load/store wildcards
    must capture equal depths, and frame ModRMs must spell
    [bp-N] with the matching width.
    """
    if len(insns) < len(expect):
        return False
    depths = []
    for ins, want in zip(insns, expect):
        raw = ins.raw.hex()
        head = want.replace("D", "")
        if not raw.startswith(head):
            return False
        wild = (len(want) - len(head)) // 2
        if wild == 0:
            if len(ins.raw) * 2 != len(want):
                return False
            continue
        if len(ins.raw) < len(head) // 2 + 1:
            return False
        if head in ("8a", "88", "8b", "89"):
            modrm = ins.raw[1]
            if (modrm >> 3) & 7 != 0:
                return False
            if modrm & 0xC7 == 0x46:
                if len(ins.raw) != 3:
                    return False
                depths.append(ins.raw[2:])
            elif modrm & 0xC7 == 0x86:
                if len(ins.raw) != 4:
                    return False
                depths.append(ins.raw[2:])
            else:
                return False
        elif head in ("a0", "a2", "a1", "a3"):
            if len(ins.raw) != 3:
                return False
            depths.append(ins.raw[1:])
        else:
            return False
    return len(depths) == 2 and depths[0] == depths[1]

def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    print("== %s" % name)
    started = False
    for ins in insns:
        if not started:
            if ins.mnemonic != "mov":
                continue
            started = True
        print("    %04X %-22s %s" % (ins.addr, ins.raw.hex(" "),
                                     ins.text))
        if started and ins.mnemonic == "mov" \
                and "es:[di], ax" in ins.text:
            break

def random_calls(exe):
    """(insns, positions) of Random-limit calls in the main segment."""
    from collections import Counter
    from tpdecomp.helpers import shape_offsets
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    targets = Counter(i.far_call[0] for i in insns
                      if i.far_call is not None)
    system_seg = targets.most_common(1)[0][0]
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])
    rnd = {off for off, shape in helpers.items()
           if shape.name == "random_limit"}
    assert len(rnd) == 1, "one random_limit helper, got %r" % (rnd,)
    pos = [n for n, i in enumerate(insns)
           if i.far_call is not None and i.far_call[1] in rnd
           and i.far_call[0] == system_seg]
    return insns, pos


def check_tail(name, exe):
    """Assert the N/F-case tail skeleton past its Random call."""
    insns, pos = random_calls(exe)
    assert len(pos) == 1, "%s: %d random calls" % (name, len(pos))
    bare = name.split("-")[0]
    tail = insns[pos[0] + 1:pos[0] + 1 + len(TAILS[bare])]
    raws = " ".join(i.raw.hex() for i in tail)
    print("%s tail: %s" % (name, raws))
    assert match_tail(tail, TAILS[bare]), \
        "%s tail mismatch: %s" % (name, raws)


def show_word(name, exe):
    """Print the Word control tail; it must stay word-form."""
    insns, pos = random_calls(exe)
    assert len(pos) == 1, "%s: %d random calls" % (name, len(pos))
    tail = insns[pos[0] + 1:pos[0] + 7]
    print("%s tail: %s" % (
        name, " ; ".join("%s %s" % (i.raw.hex(), i.text)
                         for i in tail)))
    assert not any(i.raw == b"\x99" for i in tail), \
        "%s lowers long like Integer" % name


def main():
    srcs = {name: TEMPLATE % (name, body)
            for name, body in CASES.items()}
    srcs.update({name: FTEMPLATE % (name, var, typ, body)
                 for name, (var, typ, body) in FCASES.items()})
    good = True
    for version in ("7.01", "7.0"):
        wanted = dict(srcs) if version == "7.01" else \
            {n: s for n, s in srcs.items() if n.startswith("F")}
        out = dosbox.compile_all(version, wanted, timeout=600)
        for name in wanted:
            tag = "%s-%s" % (name, version)
            if name + ".EXE" not in out:
                log = out.get(name + ".LOG", b"").decode(
                    "latin1", "replace")
                print(tag, "REJECTED:",
                      [line for line in log.splitlines()
                       if "rror" in line][:2])
                good = False
                continue
            try:
                if name in TAILS:
                    check_tail(tag, out[name + ".EXE"])
                else:
                    show_word(tag, out[name + ".EXE"])
            except AssertionError as err:
                print(tag, "MISMATCH:", err)
                show(name, out[name + ".EXE"])
                good = False
    print("RNDNOP-PROBE-OK" if good else "RNDNOP-PROBE-FAILED")
    return 0 if good else 1

if __name__ == "__main__":
    raise SystemExit(main())
