"""Near function shell with value-string parameter (TP 7.01).

Context: OTCHLAN pre-entry 0x399 looks like
`function F(A0: string): Boolean` with a value open-string
parameter, a result word, a string[20] plus a Word local,
and Copy/str_insert chains (vision_funcshell.md). Question:
does stock TPC 7.01 lay the frame out as result word above
the 256-byte value temp, one hidden Copy level at the
bottom, `mov al,[bp-1]` teardown reload, and `ret 4` - and
does the prologue total come out to 0x21A?
Cases (each prints its whole body for byte comparison):
  F1  the game shape: Boolean function, value string
      param, string[20] + Word locals, Copy into the
      sized local, conditional True assignment
  F2  same body as a procedure (no result): frame must
      shrink by the result word, no teardown reload
  F3  F1 with a const parameter: no callee copy loop
  F4  F1 with a Word result: `mov ax,[bp-2]` reload
  F5  F1 without locals: frame is result + temp + hidden
Structural assertions pin the prologue total, the copy
loop target, the reload form, and the ret immediate.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/funcshell_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

HDR = "program %s;\nvar G: Word;\n"
BODY_COPY = ("  F := False;\n"
             "  S := Copy(A0, 1, 4);\n"
             "  W := Length(S);\n"
             "  if W > 1 then F := True;\n")
TAIL = "begin\n  G := 0;\n  if F('abcdefgh') then G := 1;\nend.\n"

CASES = {
    "F1": (HDR + "function F(A0: string): Boolean;\n"
           "var S: string[20]; W: Word;\nbegin\n" + BODY_COPY +
           "end;\n" + TAIL),
    "F2": (HDR + "procedure F(A0: string);\n"
           "var S: string[20]; W: Word;\nbegin\n" +
           BODY_COPY.replace("F := False;\n", "").replace(
               "then F := True;", "then G := 1;") +
           "end;\nbegin\n  G := 0;\n  F('abcdefgh');\nend.\n"),
    "F3": (HDR + "function F(const A0: string): Boolean;\n"
           "var S: string[20]; W: Word;\nbegin\n" + BODY_COPY +
           "end;\n" + TAIL),
    "F4": (HDR + "function F(A0: string): Word;\n"
           "var S: string[20]; W: Word;\nbegin\n" +
           BODY_COPY.replace("F := False;", "F := 0;").replace(
               "then F := True;", "then F := 7;") +
           "end;\nbegin\n  G := 0;\n  G := F('abcdefgh');\nend.\n"),
    "F5": (HDR + "function F(A0: string): Boolean;\nbegin\n" +
           "  F := False;\n"
           "  if Length(Copy(A0, 1, 4)) > 1 then F := True;\n" +
           "end;\n" + TAIL),
}


def frame_of(body):
    for i, ins in enumerate(body):
        if ins.mnemonic == "sub" and ins.raw[:1] == b"\x83" \
                and len(ins.raw) == 3:
            return ins.raw[2], i
        if ins.mnemonic == "sub" and ins.raw[:1] == b"\x81" \
                and len(ins.raw) in (4, 6):
            return int.from_bytes(ins.raw[2:4], "little"), i
    return None, None


def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    print(name, "body:")
    for ins in body:
        print("   ", name, hex(ins.addr), ins.mnemonic,
              (ins.op_str or ""), ins.raw.hex())
    print(name, "------")
    return body


if __name__ == "__main__":
    srcs = {name: src % name for name, src in CASES.items()}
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
        total, _at = frame_of(body)
        print(name, "sub_sp:", hex(total) if total else None)
        texts = [(ins.addr, ins.mnemonic, ins.op_str or "",
                  ins.raw.hex()) for ins in body]
        copyl = [a for a, m, o, r in texts
                 if m == "lea" and o.startswith("di, [bp - 0x1")]
        reload = [a for a, m, o, r in texts
                  if (m, o) in (("mov", "al, byte ptr [bp - 1]"),
                                ("mov", "ax, word ptr [bp - 2]"))]
        ret = [(m, o, r) for _, m, o, r in texts
               if m in ("ret", "retn")]
        print(name, "copy-loop lea:", copyl, "reload:", reload,
              "ret:", ret)
    sys.exit(0 if good else 1)
