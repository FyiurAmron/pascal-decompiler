"""Direct bounded string assigns (TP 7.01).

Context: OTCHLAN PREFIX_26 pockets lower `DEST := SRC`
through the bounded str_insert core with the source pushed
first (vision_directassign.md): a frame string into a
stride-computed record string field (0xC381:
`T[I].F := L768`, maxlen 10; 0xC351 area: maxlen 100),
same core the Copy tails reuse with the hidden temp as
source. Question: does stock TPC 7.01 emit `push SRC far;
push DEST far; push DEST-cap; call str_insert` for a sized
record-field destination with a mul-computed address, and
is maxlen the field capacity (0xFF for open)?
Cases (global T: array[1..5] of record F10: string[10];
F100: string[100]; end; V/W: string; G: string[100]):
  D1  T[I].F10 := V (the game shape, cap 10)
  D2  T[I].F100 := W (cap 100)
  D3  T[I] := V is not spelled (record has no string
      typeless assign); instead G := V (sized global
      control, cap 100)
  D4  L := G with open frame L (maxlen FF control)
  D5  T[I].F10 := 'lit' (const source control)
Each build prints the whole P body so the push order, the
dest compute (`mov ax,70h; mul; mov di,ax; add di,base`)
and the maxlen immediate can be compared byte for byte.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/directassign_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

HDR = ("program %s;\n"
       "var T: array[1..5] of record F10: string[10];\n"
       "                           F100: string[100]; end;\n"
       "    T0: array[0..4] of record F10: string[10];\n"
       "                            F100: string[100]; end;\n"
       "    V, W: string; G: string[100]; L: string;\n"
       "procedure P(I: Word);\nvar LV: string; J: Word;\nbegin\n%s\nend;\n"
       "begin\n  V := 'abcdefgh'; W := V; G := V; L := V;\n"
       "  P(3);\nend.\n")

CASES = {
    "D1": "  T[I].F10 := V;",
    "D2": "  T[I].F100 := W;",
    "D3": "  G := V;",
    "D4": "  L := G;",
    "D5": "  T[I].F10 := 'lit';",
    "D6": ("  LV := V; J := I;\n"
           "  T[J].F10 := LV;"),
    "D7": "  T0[I].F10 := V;",
}


def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    print(name, "P body:")
    for ins in body:
        print("   ", name, hex(ins.addr), ins.mnemonic,
              (ins.op_str or ""), ins.raw.hex())
    print(name, "------")
    return body


EXPECTED_MAXLEN = {"D1": 0x0A, "D2": 0x64, "D3": 0x64,
                     "D4": 0xFF, "D5": 0x0A, "D6": 0x0A,
                     "D7": 0x0A}

if __name__ == "__main__":
    srcs = {name: HDR % (name, stmt)
            for name, stmt in CASES.items()}
    out = dosbox.compile_all("7.01", srcs, timeout=240)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        body = show(name, out[name + ".EXE"])
        texts = [(ins.addr, ins.mnemonic, ins.op_str or "",
                  ins.raw.hex()) for ins in body]
        # The P statement is the first far call after the
        # frame check: its maxlen push must carry the
        # destination capacity (0xFF for open).
        end = next(i for i, (a, m, o, r) in enumerate(texts)
                   if m in ("ret", "retn", "retf", "mov")
                   and o.startswith("sp, bp"))
        raws = [r for _, _, _, r in texts[:end]]
        maxlens = [int.from_bytes(bytes.fromhex(raws[i][2:6]),
                                  "little")
                   for i, r in enumerate(raws[:-1])
                   if r.startswith("b8") and len(r) == 6
                   and raws[i + 1] == "50"]
        ok = maxlens and maxlens[-1] == EXPECTED_MAXLEN[name]
        print(name, "statement maxlens:", [hex(v) for v in maxlens],
              "PASS" if ok else "FAIL")
        good = good and bool(ok)
    sys.exit(0 if good else 1)
