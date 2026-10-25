"""Probe 7.0: the frame TPC builds for a main-program (near) procedure.

Question: can a main-program procedure drop its whole raw frame shell
(prologue, StackCheck pair, `sub sp`, value-string copy, epilogue) and
let TPC regenerate it from a header plus declared locals, the way the
physical units do (_split_span_shell, which covers far shells only)?
The OTCHLAN 8DE0 span opens

    55 89 E5 B8 02 01 9A <check> 81 EC 02 01   ; frame, check 102h, sub sp
    8C D3 8E C3 8C DB FC 8D BE 00 FF C5 76 04  ; copy [bp+4] to [bp-100h]
    AC AA 91 30 ED F3 A4 8E DB
    ...                                        ; locals at bp-101h/bp-102h
    89 EC 5D C2 04 00                          ; mov sp,bp; pop bp; ret 4

Cases (default `{$S+}`; one procedure `P` called from the main block):
  NFVAL   procedure P(A: string); var X, Y: Byte;    (the 8DE0 header)
  NFVAL0  procedure P(A: string);                    (no locals)
  NFLOC   procedure P; var X: Integer;               (locals only)
  NFINT   procedure P(A: Integer); var X: Byte;      (word param)
  NFSOFF  as NFVAL under {$S-}
Each body touches every local and parameter once so nothing is dead.
Prints `P` (the first procedure, at offset 0) through its `ret`.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/nearframe_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "NFVAL": ("", "(A: string)", "  var X, Y: Byte;\n",
              "    X := 1; Y := 2;\n    if A = 'a' then G := X + Y;"),
    "NFVAL0": ("", "(A: string)", "",
               "    if A = 'a' then G := 1;"),
    "NFLOC": ("", "", "  var X: Integer;\n",
              "    X := 1;\n    G := X;"),
    "NFINT": ("", "(A: Integer)", "  var X: Byte;\n",
              "    X := 1;\n    G := A + X;"),
    "NFSOFF": ("{$S-}\n", "(A: string)", "  var X, Y: Byte;\n",
               "    X := 1; Y := 2;\n    if A = 'a' then G := X + Y;"),
}

TEMPLATE = """program %s;
%svar G: Word;
procedure P%s;
%sbegin
%s
end;
begin
  P%s;
end.
"""

if __name__ == "__main__":
    srcs = {}
    for name, (sw, header, var, body) in CASES.items():
        arg = "('x')" if "string" in header else (
            "(5)" if header else "")
        srcs[name] = TEMPLATE % (name, sw, header, var, body, arg)
    out = dosbox.compile_all("7.0", srcs)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(name, "FAILED:", log.splitlines()[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        insns = disassemble(bytes(mz.image[lo:hi]), 0, set())
        print(name)
        for i in insns:
            print("  %04X %-26s %s" % (i.addr, i.raw.hex(" "), i.text))
            if i.mnemonic in ("ret", "retf"):
                break
