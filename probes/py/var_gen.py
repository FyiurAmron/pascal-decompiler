"""Generate the synthetic global variable list for BOMBKI and
verify its placement by compiling a probe program under TPC 7.0.

The layout is derived from BOMBKI's code (bare [0xNN] ds
references inside verified procedure spans plus the main block,
mov di,<imm>; push ds; push di sites, longint operand
pairs, and signed uses marking Integer words).
Every gap is covered by a filler, so the layout is
contiguous from ds:0052h to ds:08A2h.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, "tests")
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from dosbox import compile_all
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

S_IO = 0x52          # first program var with native file I/O

WORD_OFFS = (
    [0x66, 0x68, 0x6A]
    + [0x1B6, 0x1B8]
    + [0x1D6]
    + [0x666, 0x668, 0x66A, 0x66C, 0x66E, 0x670, 0x672, 0x674]
    + [0x676, 0x678, 0x67A, 0x67C, 0x67E, 0x680, 0x682, 0x684, 0x688]
)
INTEGER_OFFS = (
    [0x52, 0x54, 0x56, 0x58, 0x5A, 0x5C, 0x5E, 0x60, 0x62]
    + [0x6C, 0x6E, 0x70]
    + [0x74, 0x76, 0x78, 0x7A, 0x7C]
    + list(range(0x17E, 0x1B4, 2))
    + list(range(0x1C2, 0x1D6, 2))
    + list(range(0x1D8, 0x1E2, 2))
    + [0x212]
    + [0x216, 0x218]
    + [0x222, 0x224]
    + [0x22E, 0x230]
    + [0x248, 0x24A]
    + [0x664, 0x686, 0x68A, 0x68C]
)
LONGINT_OFFS = [0x21A, 0x21E]
STRING_OFFS = [0x264, 0x564]
TEXT_OFFS = [0x7E, 0x6A2, 0x7A2]
BYTE_ARR = (0x24C, 23)          # 0x24C..0x262
FILLERS = [
    (0x64, 2), (0x72, 2), (0x1B4, 2), (0x1BA, 8),
    (0x1E2, 48), (0x214, 2), (0x226, 8), (0x232, 22),
    (0x263, 1), (0x364, 512), (0x68E, 20),
]


def nm(off):
    return "G%04X" % off


def fillnm(off):
    return "F%04X" % off


def build_layout():
    """Ordered (kind, offset, size, decl) entries."""
    items = []
    for o in WORD_OFFS:
        items.append(("word", o, 2, "%s: Word" % nm(o)))
    for o in INTEGER_OFFS:
        items.append(("integer", o, 2, "%s: Integer" % nm(o)))
    for o in LONGINT_OFFS:
        items.append(("longint", o, 4, "%s: LongInt" % nm(o)))
    for o in STRING_OFFS:
        items.append(("string", o, 256, "%s: string" % nm(o)))
    for o in TEXT_OFFS:
        items.append(("text", o, 256, "%s: Text" % nm(o)))
    bo, bn = BYTE_ARR
    items.append(("bytes", bo, bn,
                  "B%04X: array[0..%d] of Byte" % (bo, bn - 1)))
    for o, n in FILLERS:
        items.append(("filler", o, n,
                      "%s: array[0..%d] of Byte" % (fillnm(o), n - 1)))
    items.sort(key=lambda it: it[1])
    return items


def check_contiguous(items):
    pos = S_IO
    for kind, off, size, decl in items:
        assert off == pos, (
            "gap/overlap at %04X: expected %04X, got %04X (%s)"
            % (off, pos, off, decl))
        pos = off + size
    return pos


def emit_var_section(items):
    lines = ["var"]
    lines.append("  { synthetic global list: reproduces the original"
                 " data-segment layout. Names encode the original"
                 " ds: offset.")
    lines.append("    F entries are unreferenced gaps. TPC 7.0"
                 " starts program data at ds:0052h when the program"
                 " reads or writes file")
    lines.append("    data and at ds:0050h otherwise, so the offsets"
                 " hold as soon as the first read or write lands. }")
    for kind, off, size, decl in items:
        if kind == "filler":
            lines.append("  %s; { unreferenced gap"
                         " filler bytes at ds:%04Xh }"
                         % (decl, off))
        else:
            lines.append("  %s; { ds:%04Xh }" % (decl, off))
    return "\n".join(lines) + "\n"


def emit_probe(items):
    """Probe program: references every var to read back its offset."""
    body = []
    for kind, off, size, decl in items:
        if kind == "word":
            body.append("  %s := 1;" % nm(off))
        elif kind == "integer":
            body.append("  %s := 1;" % nm(off))
        elif kind == "longint":
            body.append("  %s := 1;" % nm(off))
        elif kind == "string":
            body.append("  if %s = 'XY' then %s := 1;"
                        % (nm(off), nm(WORD_OFFS[0])))
        elif kind == "text":
            body.append("  Assign(%s, '');" % nm(off))
        elif kind == "bytes":
            for i in range(size):
                body.append("  B%04X[%d] := %d;"
                            % (off, i, (i % 7) + 1))
    # native I/O usage: forces the ds:0052h program-data base
    body.append("  writeln(%s, %s);" % (nm(TEXT_OFFS[2]),
                                         nm(STRING_OFFS[0])))
    body.append("  Close(%s);" % nm(TEXT_OFFS[2]))
    head = ["program VARPROBE;", "var"]
    decls = []
    for kind, off, size, decl in items:
        decls.append("  " + decl + ";")
    return ("\n".join(head + decls) + "\nbegin\n"
            + "\n".join(body) + "\nend.\n")


def collect_ds_refs(exe_bytes):
    """ds references in the code region only: the main
    block frame (push bp; mov bp,sp) marks the start of
    code; everything before it is the string-const area
    whose linear-sweep decode would produce false hits."""
    mz = parse_mz(exe_bytes)
    lo, hi = main_segment(mz)
    image = mz.image
    frame = image.find(b"\x55\x89\xe5", lo, hi)
    assert frame >= 0, "main-block frame not found"
    insns = disassemble(image[frame:hi], frame,
                        mz.reloc_linear())
    refs = set()
    for i, ins in enumerate(insns):
        t = ins.text
        m = re.search(r"\[(0x[0-9a-f]+)\]", t)
        if m and "ss:" not in t:
            a = int(m.group(1), 16)
            if a >= S_IO:
                refs.add(a)
        m = re.match(r"^mov di, (0x[0-9a-f]+)$", t)
        if m and i + 1 < len(insns) \
                and insns[i + 1].text == "push ds":
            a = int(m.group(1), 16)
            if a >= S_IO:
                refs.add(a)
    return refs


def expected_refs(items):
    exp = set()
    for kind, off, size, decl in items:
        if kind in ("word", "integer", "longint", "string", "text"):
            exp.add(off)
        elif kind == "longint":
            exp.update((off, off + 2))
        elif kind == "bytes":
            exp.update(range(off, off + size))
    for o in LONGINT_OFFS:
        exp.update((o, o + 2))
    return exp


def main():
    items = build_layout()
    end = check_contiguous(items)
    print("layout contiguous: ds:%04Xh..ds:%04Xh (%d bytes)"
          % (S_IO, end - 1, end - S_IO))

    section = emit_var_section(items)
    out = Path("build/tmp/varlist.pas")
    out.write_text(section)
    print("wrote %s (%d lines)" % (out, len(section.splitlines())))

    probe = emit_probe(items)
    pout = Path("build/tmp/varprobe.pas")
    pout.write_text(probe)

    res = compile_all("7.0", {"VARPROBE": probe})
    if "VARPROBE.EXE" not in res:
        for k, v in res.items():
            print(k, v[:600])
        sys.exit(1)
    refs = collect_ds_refs(res["VARPROBE.EXE"])
    exp = expected_refs(items)
    missing = sorted(exp - refs)
    extra = sorted(refs - exp)
    print("expected refs: %d, observed: %d" % (len(exp), len(refs)))
    if missing:
        print("MISSING (vars not at their offsets):")
        for a in missing:
            print("  ds:%04X" % a)
    if extra:
        print("EXTRA (unexpected refs):")
        for a in extra:
            print("  ds:%04X" % a)
    if not missing and not extra:
        print("PLACEMENT VERIFIED: every var sits at its original"
              " ds offset")


if __name__ == "__main__":
    main()
