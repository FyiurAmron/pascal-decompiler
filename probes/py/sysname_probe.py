"""Probe 7.0/7.01: can source code name a System helper's code address?

Context: the OTCHLAN bundle still holds ~2000 raw `call TPDR1BAE + off`
asm calls into System helpers (StrEqual 0B5Bh, StackCheck 0530h,
WriteLn/str helpers). They resolve only against the extracted System OBJ
(TPD1BAE), which therefore cannot be demoted. Premise under test: TP 7
gives source no name for System's internal helpers, so such a call
cannot be spelled against the implicit System and the sites must become
Pascal statements. Cases (each one statement; compile result printed):
  SN1  asm call UpCase end              (public System function, BASM)
  SN2  asm call System.UpCase end       (qualified)
  SN3  P := @UpCase;                    (address of a System routine)
  SN4  asm call System.@StrEqual end    (Delphi-style helper name)
  SN5  asm call StrEqual end            (bare helper name)
  SN6  asm call System end              (the unit itself)
Twin cases (a Pascal control plus a BASM twin in one program, so one
link arbitrates: the two far calls must carry identical operands).
All fail Error 160 like the bare forms (both versions), so arg
setup was not the confound:
  SN7  W := Random(15) + asm call Random twin
  SN8  W := Random(15) + asm call System.Random twin
  SN10 C := UpCase(C) + asm call System.UpCase twin (with arg setup)
Inline cases (inline emits raw bytes; do its symbolic elements name
System with relocations? each guesses an element syntax for the far
call's segment:offset after a `mov ax, 15 ; push ax` head).
All fail Error 133 (both versions); INL0A/INL0C/INL0D pin the
control syntaxes (105/143/143), INL0B (`>W`) compiles:
  INL1 inline($B8/$0F/$00/$50/$9A/<System.Random/>System.Random)
  INL2 inline($B8/$0F/$00/$50/$9A/<Random/>Random)
  INL3 inline($B8/$0F/$00/$50/$9A/>System.Random/<System.Random)
  INL4 inline($B8/$0F/$00/$50/$9A/System.Random)
Extra BASM form (fails Error 160 both versions):
  SN11 asm call far ptr System.Random end
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/sysname_probe.py
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

CASES = {
    "SN1": "asm call UpCase end;",
    "SN2": "asm call System.UpCase end;",
    "SN3": "P := @UpCase;",
    "SN4": "asm call System.@StrEqual end;",
    "SN5": "asm call StrEqual end;",
    "SN6": "asm call System end;",
    "SN11": "asm call far ptr System.Random end;",
}

INL = {
    "INL1": "inline($B8/$0F/$00/$50/$9A/<System.Random/>System.Random);",
    "INL2": "inline($B8/$0F/$00/$50/$9A/<Random/>Random);",
    "INL3": "inline($B8/$0F/$00/$50/$9A/>System.Random/<System.Random);",
    "INL4": "inline($B8/$0F/$00/$50/$9A/System.Random);",
}

INL_TEMPLATE = """program %s;
var W: Word;
begin
  W := Random(15);
  %s
end.
"""

INL_CTL = {
    "INL0A": ("W := 1;", "inline(<W);"),
    "INL0B": ("W := 1;", "inline(>W);"),
    "INL0C": ("Q;", "inline(<Q/>Q);"),
    "INL0D": ("Q;", "inline(Q);"),
}

INL_CTL_TEMPLATE = """program %s;
var W: Word;
procedure Q; far;
begin
end;
begin
  %s
  %s
end.
"""

TEMPLATE = """program %s;
var P: Pointer;
begin
  %s
end.
"""

TWINS = {
    "SN7": ("W := Random(15);",
            "call Random"),
    "SN8": ("W := Random(15);",
            "call System.Random"),
    "SN10": ("C := UpCase(C);",
             "call System.UpCase"),
}

TWIN_TEMPLATE = """program %s;
var W: Word;
    C: Char;
begin
  %s
  asm
    mov ax, 15
    push ax
    %s
    mov W, ax
  end;
end.
"""

TWIN10_TEMPLATE = """program %s;
var W: Word;
    C: Char;
begin
  C := 'a';
  %s
  asm
    mov al, C
    push ax
    %s
    mov C, al
  end;
end.
"""


def _twin_operands(exe):
    """Raw operands of every far call in the main body, in order."""
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    return [i.raw for i in insns if i.raw[:1] == b"\x9a"]


if __name__ == "__main__":
    for version in ("7.0", "7.01"):
        srcs = {n: TEMPLATE % (n, body) for n, body in CASES.items()}
        for name, (control, twin) in TWINS.items():
            template = TWIN10_TEMPLATE if name == "SN10" \
                else TWIN_TEMPLATE
            srcs[name] = template % (name, control, twin)
        for name, body in INL.items():
            srcs[name] = INL_TEMPLATE % (name, body)
        for name, (first, second) in INL_CTL.items():
            srcs[name] = INL_CTL_TEMPLATE % (name, first, second)
        out = dosbox.compile_all(version, srcs, timeout=600)
        for name in list(CASES) + list(TWINS) + list(INL) \
                + list(INL_CTL):
            if name + ".EXE" in out:
                if name not in TWINS and name not in INL:
                    print("%s %s compiles" % (version, name))
                    continue
                ops = _twin_operands(out[name + ".EXE"])
                same = len(ops) >= 2 and ops[-1] == ops[-2]
                print("%s %s twin far calls: %s identical=%s"
                      % (version, name,
                         [o.hex(" ") for o in ops], same))
                continue
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            err = [l.strip() for l in log.splitlines() if "rror" in l]
            print("%s %s FAILS -> %s" % (version, name, err[:2]))
