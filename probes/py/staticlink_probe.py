"""Probe nested-call static links and link-derived far args (7.01 and 7.0).

A nested procedure receives its parent frame as a pushed static
link inside `ret N` (PARAM pins `push [bp+4]; push bp` for a
depth-2 callee). When a middle procedure passes an outer
variable's address down, the address computes through its own
link. Cases (each under {$G+} and {$G-}):

  SLG/SLN  Outer(buf) > Middle(m) > Inner(p: Pointer; flag:
           Byte); Middle calls Inner(@buf, 1) and Inner reads
           Middle's m, so both links are live. Pins the link
           pushes, the link-only `ret 2`, the `ret 8`, and the
           mov/add far-setup spelling of the derived address.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/staticlink_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz, main_segment

TMPL = ("program %s;\n{$%s}{$S-}\nvar done: Boolean;\n"
        "procedure Outer;\nvar buf: array[0..9] of Byte;\n"
        "  procedure Middle;\n  var m: Byte;\n"
        "    procedure Inner(p: Pointer; flag: Byte);\n"
        "    begin\n"
        "      if flag = m then done := p <> nil;\n"
        "    end;\n"
        "  begin\n"
        "    Inner(@buf, 1);\n"
        "  end;\n"
        "begin\n"
        "  Middle;\n"
        "end;\n"
        "begin\n"
        "  Outer;\n"
        "end.\n")

CASES = {
    "SLG": TMPL % ("SLG", "G+"),
    "SLN": TMPL % ("SLN", "G-"),
}


def spans_of(code):
    """(start, body-insns-to-first-return) per frame prologue."""
    starts = []
    k = 0
    while k < len(code):
        if code[k:k + 3] == b"\x55\x89\xe5":
            starts.append(k)
            k += 3
        elif k + 4 <= len(code) and code[k] == 0xC8 \
                and code[k + 3] == 0x00:
            starts.append(k)
            k += 4
        else:
            k += 1
    out = []
    for n, s in enumerate(starts):
        e = starts[n + 1] if n + 1 < len(starts) else len(code)
        kept = []
        for ins in disassemble(code[s:e], s, set()):
            kept.append(ins)
            if ins.mnemonic in ("ret", "retf", "lret", "iret"):
                break
        out.append((s, kept))
    return out


for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=300)
    for name in CASES:
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-200:])
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
        spans = [(s, [i for i in body])
                 for s, body in spans_of(seg)]
        # Inner: the only span returning 8 (link + far + word).
        inners = [(s, b) for s, b in spans
                  if b and b[-1].raw == b"\xc2\x08\x00"]
        assert len(inners) == 1, (version, name, len(inners))
        istart, ibody = inners[0]
        assert b"\x36" in b"".join(i.raw for i in ibody), \
            (version, name, "inner reads no link")
        # Middle: the span calling Inner; link-only ret 2.
        middles = [(s, b) for s, b in spans
                   if any(i.mnemonic == "call"
                          and i.branch_target == istart
                          for i in b)]
        assert len(middles) == 1, (version, name, len(middles))
        mstart, mbody = middles[0]
        assert mbody[-1].raw == b"\xc2\x02\x00", \
            (version, name, mbody[-1].raw.hex())
        call_at = next(k for k, i in enumerate(mbody)
                       if i.mnemonic == "call"
                       and i.branch_target == istart)
        # ... push bp link immediately before the call.
        assert mbody[call_at - 1].raw == b"\x55", \
            (version, name, [i.text for i in mbody])
        # Flag const, then the link-derived far setup.
        if name == "SLG":
            assert mbody[call_at - 2].raw == b"\x6a\x01", \
                (version, name, [i.text for i in mbody])
            setup = mbody[call_at - 6:call_at - 2]
        else:
            assert mbody[call_at - 2].raw == b"\x50", \
                (version, name, [i.text for i in mbody])
            assert mbody[call_at - 3].raw == b"\xb0\x01", \
                (version, name, [i.text for i in mbody])
            setup = mbody[call_at - 7:call_at - 3]
        mov, add, segp, offp = setup
        assert mov.mnemonic == "mov", (version, name, mov.text)
        base = mov.text[4:].partition(",")[0]
        assert base in ("bx", "si", "di"), (version, name, mov.text)
        assert add.mnemonic == "add" \
            and add.text[4:].partition(",")[0] == base, \
            (version, name, add.text)
        assert segp.text in ("push ds", "push ss", "push cs",
                             "push es"), (version, name, segp.text)
        assert offp.text == f"push {base}", \
            (version, name, offp.text)
        # Outer passes its own bp as Middle's link-only arg.
        outers = [(s, b) for s, b in spans
                  if any(i.mnemonic == "call"
                         and i.branch_target == mstart
                         for i in b)]
        assert len(outers) == 1, (version, name, len(outers))
        ocall = next(k for k, i in enumerate(outers[0][1])
                     if i.mnemonic == "call"
                     and i.branch_target == mstart)
        assert outers[0][1][ocall - 1].raw == b"\x55", \
            (version, name, [i.text for i in outers[0][1]])
        print(version, name, "link+derived-far ok")
print("STATICLINK-PROBE-OK")
