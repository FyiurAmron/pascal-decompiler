"""Var-parameter read emission shapes (TP 7.01).

Context: OTCHLAN's P55CA takes `var A2: Word`
(store-only, so the Word is a recovery default) while its
only global actual G0C12 carries two `cwd` widenings
(positive Integer evidence). The slot-vote re-carve flips
such a slot to Integer - sound only when the callee body
never reads it unsigned.
Question: which bytes does TPC emit for var Word/Integer
reads, and does the `les` always sit adjacent to its
access (no call in between)?
Cases:
  W1 `GL := W` (expect les, mov ..,es:[..], xor dx,dx)
  I1 `GL := I` (expect les, mov ..,es:[..], cwd)
  W2 reads across calls (expect no call between any les
     and its access)
  I2 same for Integer
PASS: W1 shows the xor triple, I1 the cwd triple, and
every les in W2/I2 reaches an es: access before any call
or return.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/slotread_probe.py
"""
import re
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import analyse

PROG = """program %s;
var G: Integer; W0: Word; I0: Integer; GL: LongInt;
procedure P; begin G := G + 1; end;
procedure Q(var W: Word; var I: Integer);
begin
  %s
end;
begin
  G := 0;
  Q(W0, I0);
end.
"""

CASES = {
    "W1": PROG % ("W1", "GL := W;"),
    "I1": PROG % ("I1", "GL := I;"),
    "W2": PROG % ("W2", "P; GL := W; P; GL := W + 1; P;"),
    "I2": PROG % ("I2", "P; GL := I; P; GL := I + 1; P;"),
}

LES = re.compile(r"^les (ax|bx|cx|dx|si|di|bp), .*\[bp \+ ")
LOAD = re.compile(r"^mov (?:ax|bx|cx|dx|si|di), "
                  r"(?:word ptr )?es:\[(ax|bx|cx|dx|si|di|bp)\]$")


def procs(exe):
    art, split, _, _, _ = analyse(exe)
    return list(disassemble(bytes(split.pre_entry), 0, set()))


def extension(body):
    """Extension after the first les-linked es-load, or None."""
    for i, ins in enumerate(body):
        m = LOAD.match(ins.text)
        if m is None or i + 1 >= len(body):
            continue
        reg = m.group(1)
        for back in range(i - 1, max(-1, i - 6), -1):
            prev = body[back]
            if prev.mnemonic == "les" \
                    and prev.text.startswith(f"les {reg}, "):
                return body[i + 1].text
        return None
    return None


def les_strays(body):
    """Les insns not reaching an es access before call/ret."""
    stray = 0
    for i, ins in enumerate(body):
        m = LES.match(ins.text)
        if m is None:
            continue
        reg = m.group(1)
        ok = False
        for nxt in body[i + 1:i + 7]:
            if nxt.mnemonic in ("call", "lcall", "ret", "retf",
                                "retn", "iret"):
                break
            if f"es:[{reg}]" in nxt.text:
                ok = True
                break
        if not ok:
            stray += 1
    return stray


if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CASES, timeout=240)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            print(name, "COMPILE-FAIL")
            good = False
    if not good:
        sys.exit(1)
    ext_w = extension(procs(out["W1.EXE"]))
    ext_i = extension(procs(out["I1.EXE"]))
    ok_w = ext_w == "xor dx, dx"
    ok_i = ext_i in ("cwd", "cdq")
    print("W1:", ext_w, "PASS" if ok_w else "FAIL")
    print("I1:", ext_i, "PASS" if ok_i else "FAIL")
    good = ok_w and ok_i
    for name in ("W2", "I2"):
        bad = les_strays(procs(out[name + ".EXE"]))
        ok = bad == 0
        print(name, "stray les:", bad, "PASS" if ok else "FAIL")
        good = good and ok
    sys.exit(0 if good else 1)
