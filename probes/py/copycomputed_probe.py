"""Copy with computed Length operands (TP 7.01).

Context: OTCHLAN PREFIX_26 closes `L1024 :=
Copy(...)` (game 0xC3CD-0xC408) with a computed index
(`Length` byte, add 6, inc, inc) and a computed count
(subtrahend length to dx first, minuend length minus 6,
subtract dx). Vision vision_copycomputed.md hypothesizes
`Copy(L256, Succ(Succ(Length(L768) + 6)), Length(L256)
- 6 - Length(L768))`. The game token stream is the
oracle; probe streams normalize depths by order of
appearance and calls by core name.
Cases:
  K1 as-written (expect EQUAL to the game)
  K2 Succ(Length(T) + 6 + 1) index (ambiguity probe)
  K3 Length(T) + 8 index (folded control)
  K4 Length(S) - (6 + Length(T)) count (assoc control)
  K5 K1 recompiled under 7.0 (version axis)
  K6 Length(T) + 6 + 1 + 1 index (second ambiguity probe)
K1/K2/K5/K6 reproduce the game token stream exactly (the
index spelling is three-way ambiguous: TPC lowers each
trailing +1 as inc without folding); K3 folds to add 8
and K4 stages the parenthesized count differently.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/copycomputed_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

# Game 0xC3CD-0xC408 as (mnemonic, operands) with depths by
# order of appearance (D0 result, D1 src, D2 T, D3 dest).
GAME = [
    ("lea", "[D0]"), ("push", "ss"), ("push", "di"),
    ("lea", "[D1]"), ("push", "ss"), ("push", "di"),
    ("mov", "al,[D2]"), ("xor", "ah,ah"), ("add", "ax,6"),
    ("inc", "ax"), ("inc", "ax"), ("push", "ax"),
    ("mov", "al,[D2]"), ("xor", "ah,ah"), ("mov", "dx,ax"),
    ("mov", "al,[D1]"), ("xor", "ah,ah"), ("sub", "ax,6"),
    ("sub", "ax,dx"), ("push", "ax"),
    ("lcall", "copy_fn"),
    ("lea", "[D3]"), ("push", "ss"), ("push", "di"),
    ("mov", "ax,255"), ("push", "ax"),
    ("lcall", "insert"),
]

TEMPLATE = """program %s;
procedure P;
var S, T, D: string;
begin
  S := 'abcdefghij'; T := 'xyz';
  D := %s;
end;
begin
  P;
end.
"""

CASES = {
    "K1": "Copy(S, Succ(Succ(Length(T) + 6)), "
          "Length(S) - 6 - Length(T))",
    "K2": "Copy(S, Succ(Length(T) + 6 + 1), "
          "Length(S) - 6 - Length(T))",
    "K3": "Copy(S, Length(T) + 8, Length(S) - 6 - Length(T))",
    "K4": "Copy(S, Succ(Succ(Length(T) + 6)), "
          "Length(S) - (6 + Length(T)))",
    "K5": "Copy(S, Succ(Succ(Length(T) + 6)), "
          "Length(S) - 6 - Length(T))",
    "K6": "Copy(S, Length(T) + 6 + 1 + 1, "
          "Length(S) - 6 - Length(T))",
}

VERSION_70 = ("K5",)


def stream(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    calls = [i for i in body if i.far_call is not None]
    system_seg = max({i.far_call[0] for i in calls},
                     key=lambda s: sum(1 for i in calls
                                       if i.far_call[0] == s))
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        bytes(mz.image[system_seg * 16:bounds[system_seg] * 16]))
    at = next(n for n, i in enumerate(body)
              if i.mnemonic == "lcall" and i.far_call is not None
              and getattr(helpers.get(i.far_call[1]), "name", "")
              == "str_copy_fn")
    end = next(n for n, i in enumerate(body)
               if n > at and i.mnemonic == "lcall"
               and i.far_call is not None
               and getattr(helpers.get(i.far_call[1]), "name", "")
               == "str_insert")
    window = body[max(0, at - 24):end + 1]
    window = window[next(n for n, i in enumerate(window)
                        if i.mnemonic == "lea"):]
    depths = {}
    out = []
    for ins in window:
        op = (ins.op_str or "").replace(" ", "")
        op = op.replace("byteptr", "").replace("wordptr", "")
        if "[bp-0x" in op:
            depth = op.split("0x")[1].rstrip("]")
            if depth not in depths:
                depths[depth] = f"D{len(depths)}"
            op = op.replace(f"[bp-0x{depth}]",
                            f"[{depths[depth]}]")
        if op.startswith("di,["):
            op = op[3:]
        if ins.mnemonic == "lcall" and ins.far_call is not None:
            shape = helpers.get(ins.far_call[1])
            cname = shape.name if shape else "?"
            op = {"str_copy_fn": "copy_fn",
                  "str_insert": "insert"}.get(cname, cname)
        elif ins.mnemonic == "mov" and op.startswith("ax,"):
            try:
                op = f"ax,{int(op[3:], 0)}"
            except ValueError:
                pass
        elif ins.mnemonic in ("add", "sub") and op.startswith("ax,"):
            try:
                op = f"ax,{int(op[3:], 0)}"
            except ValueError:
                pass
        out.append((ins.mnemonic, op))
    return out


EXPECTED = {"K1": True, "K2": True, "K3": False, "K4": False,
            "K5": True, "K6": True}


if __name__ == "__main__":
    srcs = {name: TEMPLATE % (name, CASES[name])
            for name in CASES if name not in VERSION_70}
    out = dosbox.compile_all("7.01", srcs, timeout=240)
    srcs70 = {name: TEMPLATE % (name, CASES[name])
              for name in VERSION_70}
    out.update(dosbox.compile_all("7.0", srcs70, timeout=240))
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        got = stream(out[name + ".EXE"])
        same = got == GAME
        ok = same == EXPECTED[name]
        print(name, "EQUAL" if same else "DIFFERS",
              "PASS" if ok else "FAIL")
        if not same and EXPECTED[name]:
            for g, w in zip(GAME, got):
                mark = " " if g == w else "*"
                print(f"  {mark} game {g} probe {w}")
            if len(got) != len(GAME):
                print(f"   lengths {len(GAME)} vs {len(got)}")
                print("   probe tail:", got[len(GAME):])
        good = ok and good
    sys.exit(0 if good else 1)
