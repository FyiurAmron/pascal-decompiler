"""Threaded append with bounded assignback (TP 7.01).

Context: OTCHLAN PREFIX_22 lowers `L4A := 'txkarcz' + L4A`
as a copy-opened chain (temp := literal), a bare append of
the accumulator, and a bounded insert closing back capped
at the destination capacity (vision_threadedappend.md).
Question: does stock TPC 7.01 thread the accumulator the
same way (copy leaves dest riding, append pops one ptr,
insert closes with dest maxlen), and is the closing
maxlen the destination capacity (0x46 for string[70])?
Cases (D open, D70: string[70], S open):
  E1  D := S + D (accumulator both sides, open)
  E2  D := 'txkarcz' + D (literal source, open)
  E3  D70 := 'txkarcz' + D70 (the 5925 shape, expect 0x46)
  E4  D70 := S + D70 (var source, sized, expect 0x46)
  E5  D := S + W (distinct dest control, expect 0xFF)
  E14 E8 plus a preceding string statement (neighbor)
  E15 E8 plus a trailing string statement (neighbor)
  E16 E8 with a Copy call appended (in-expression call)
  E17 F70 := Concat('txkarcz', F70) (Concat spelling)
Each main performs setup assigns plus the one statement;
bodies print whole with core names, and every maxlen
triple must be 0xFF or the destination capacity (E9/E10
additionally allow 0xC8 for the T200 setup assigns).
E13 nests the concat. E8's full bytes match the game
exactly (the earlier "implicit scratch" verdict was a
3-insn window artifact: the opener lea sits 4-6 back);
multi-statement chains repeat the full setup, so the
game shape is the single statement. E14-E17 perturb
neighbors, in-expression calls, and Concat: all keep
the E8 shape.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/threadappend_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

TEMPLATE = """program %s;
var D, S, W, T: string;
var D70: string[70];
procedure P;
var F70: string[70]; F: string; T200: string[200];
begin
  %s
end;
begin
  %s
end.
"""

CASES = {
    "E1": ("  D := S + D;",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E2": ("  D := 'txkarcz' + D;",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E3": ("  D70 := 'txkarcz' + D70;",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E4": ("  D70 := S + D70;",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E5": ("  D := S + W;",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E6": ("  T := 'txkarcz'; T := T + D70; D70 := T;",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E7": ("  T := 'txkarcz'; D70 := T + D70;",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E8": ("  F70 := 'txkarcz' + F70;",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E9": ("  T200 := 'txkarcz'; T200 := T200 + D70; D70 := T200;",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E10": ("  T200 := 'txkarcz'; D70 := T200 + D70;",
            "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E11": ("  D70 := S;",
            "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E12": ("  D := S;",
            "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E14": ("  T := S; F70 := 'txkarcz' + F70;",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E15": ("  F70 := 'txkarcz' + F70; T := S;",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E16": ("  F70 := 'txkarcz' + F70 + Copy(S, 1, 2);",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E17": ("  F70 := Concat('txkarcz', F70);",
           "  S := 'abcdefgh'; W := 'xy'; P;"),
    "E13": ("  D70 := (S + W) + D70;",
            "  S := 'abcdefgh'; W := 'xy'; P;"),
}

EXPECTED_MAXLEN = {"E1": 0xFF, "E2": 0xFF, "E3": 0x46,
                   "E4": 0x46, "E5": 0xFF, "E6": 0x46,
                   "E7": 0x46, "E8": 0x46, "E9": 0x46,
                   "E10": 0x46, "E11": 0x46, "E12": 0xFF,
                   "E13": 0x46, "E14": 0x46, "E15": 0x46,
                   "E16": 0x46, "E17": 0x46}


def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    calls = [i for i in body if i.far_call is not None]
    system_seg = max({i.far_call[0] for i in calls},
                     key=lambda seg_: sum(1 for i in calls
                                          if i.far_call[0] == seg_))
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        bytes(mz.image[system_seg * 16:bounds[system_seg] * 16]))
    cores = []
    for ins in body:
        if ins.mnemonic != "lcall" or ins.far_call is None:
            continue
        shape = helpers.get(ins.far_call[1])
        if shape is not None and shape.name.startswith("str_"):
            cores.append((hex(ins.addr), shape.name))
    print(name, "cores:", cores)
    first = next((n for n, ins in enumerate(body)
                  if ins.mnemonic == "lcall" and ins.far_call is not None
                  and getattr(helpers.get(ins.far_call[1]), "name", "")
                  == "str_copy"), None)
    last = next((n for n in range(len(body) - 1, -1, -1)
                 if body[n].mnemonic == "lcall"
                 and body[n].far_call is not None
                 and getattr(helpers.get(body[n].far_call[1]), "name", "")
                 == "str_insert"), None)
    if first is None or last is None:
        print(name, "NO CHAIN FOUND")
        return body
    first = max(0, first - 3)
    for ins in body[first:last + 1]:
        extra = ""
        if ins.mnemonic == "lcall" and ins.far_call is not None:
            shape = helpers.get(ins.far_call[1])
            extra = " << " + (shape.name if shape else "?")
        print(name, hex(ins.addr), ins.mnemonic,
              (ins.op_str or ""), ins.raw.hex(), extra)
    print(name, "------")
    return body


if __name__ == "__main__":
    srcs = {name: TEMPLATE % ((name,) + stmt)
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
        triples = []
        raws = [ins.raw.hex() for ins in body]
        for i, raw in enumerate(raws[:-2]):
            if raw.startswith("b8") and len(raw) == 6 \
                    and raws[i + 1] == "50" \
                    and raws[i + 2].startswith("9a"):
                triples.append(int.from_bytes(
                    bytes.fromhex(raw[2:6]), "little"))
        want = EXPECTED_MAXLEN[name]
        allowed = {want, 0xFF} | (
            {0xC8} if name in ("E9", "E10") else set())
        ok = triples.count(want) >= 1 and all(
            t in allowed for t in triples)
        print(name, "maxlen triples:",
              [hex(v) for v in triples],
              "PASS" if ok else "FAIL")
        good = good and bool(ok)
    sys.exit(0 if good else 1)
