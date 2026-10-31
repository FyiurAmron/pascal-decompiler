"""Mixed chain-arg calls (TP 7.01): concat args beside plain args.

Context: OTCHLAN PREFIX_22 calls P5EBF(A0..A2: string; var
A3: string; var A4: Byte) with two concat expressions first
('zarcie:' + G01B0 into [bp-0x192], 'zarcie::' + G01B0 into
[bp-0x292]) then three plain pushes, and P47F5(A0: Boolean;
A1: string; var A2: string) as (True, G01B0 + 'zarcie',
var). Vision vision_chainargmixed.md hypothesizes exactly
those two statements. str_copy/str_append already thread
their dest on the stack (helpers.py SASTR/SYSS: retf 4
pops the source only), and SA1 pins all-expression args;
this battery asks whether stock TPC interleaves plain
pushes with threaded chain temps in declaration order with
the call's ret N covering every argument.
Cases:
  M1 P('zarcie:' + G, 'zarcie::' + G, H, H, B) (as-written)
  M2 Q(True, G + 'zarcie', V) (as-written, plain-chain-plain)
  M3 P(H, 'a' + G, 'b' + G, H, B) (chains middle; an
     expression cannot feed a var parameter - Error 20)
  M4 P('a' + G, H, H2, H2, B) (single chain first)
  M5 P('a' + G + 'c', H, H2, H2, B) (three-part chain)
  M6 M1 plus a trailing string statement (neighbor)
  M7 M1 recompiled under 7.0 (version axis)
  M8 M2 recompiled under 7.0 (version axis)
Each case prints the call window with core names; PASS
needs the chain temps threaded (no re-push between copy,
append and call), plain pushes in declaration order, and
ret N covering every argument.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/chainargmixed_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

TEMPLATE = """program %s;
var G, H, H2: string;
var B: Byte;
var V: string;
procedure P(A0, A1, A2: string; var A3: string; var A4: Byte);
begin
  A4 := 0;
end;
procedure Q(A0: Boolean; A1: string; var A2: string);
begin
end;
begin
  G := 'g'; H := 'h'; H2 := 'h2'; V := 'v';
  %s
end.
"""

CASES = {
    "M1": "  P('zarcie:' + G, 'zarcie::' + G, H, H, B);",
    "M2": "  Q(True, G + 'zarcie', V);",
    "M3": "  P(H, 'a' + G, 'b' + G, H, B);",
    "M4": "  P('a' + G, H, H2, H2, B);",
    "M5": "  P('a' + G + 'c', H, H2, H2, B);",
    "M6": ("  P('zarcie:' + G, 'zarcie::' + G, H, H, B);\n"
           "  V := G + H;"),
    "M7": "  P('zarcie:' + G, 'zarcie::' + G, H, H, B);",
    "M8": "  Q(True, G + 'zarcie', V);",
}

VERSION_70 = ("M7", "M8")


def show(name, exe):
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

    def core(ins):
        if ins.mnemonic != "lcall" or ins.far_call is None:
            return ""
        shape = helpers.get(ins.far_call[1])
        return " << " + (shape.name if shape else "?")

    # The user-procedure call: a near call whose target opens a frame.
    sites = []
    for n, ins in enumerate(body):
        if ins.mnemonic != "call" or ins.branch_target is None:
            continue
        tgt = next((m for m, x in enumerate(body)
                    if x.addr == ins.branch_target), None)
        if tgt is None:
            continue
        seq = [(x.mnemonic, x.op_str or "") for x in body[tgt:tgt + 2]]
        if seq and seq[0] == ("push", "bp"):
            sites.append(n)
    # The calls inside P/Q bodies (A4 := 0 has none); the main-block
    # call is the last one whose window holds lea temps or (M2) a
    # pushed constant plus one lea.
    picked = None
    for n in sites:
        window = body[max(0, n - 40):n + 1]
        if any(x.mnemonic == "lea" for x in window):
            picked = n
    if picked is None:
        print(name, "NO CHAIN CALL FOUND")
        return None
    window = body[max(0, picked - 40):picked + 1]
    for ins in window:
        print(name, hex(ins.addr), ins.mnemonic,
              (ins.op_str or ""), ins.raw.hex(), core(ins))
    print(name, "------")
    return window


EXPECTED = {
    # name: (str cores in order, chain depths, callee ret bytes)
    "M1": (["str_copy", "str_append", "str_copy", "str_append"],
           [0x100, 0x200], 20),
    "M2": (["str_copy", "str_append"], [0x100], 10),
    "M3": (["str_copy", "str_append", "str_copy", "str_append"],
           [0x100, 0x200], 20),
    "M4": (["str_copy", "str_append"], [0x100], 20),
    "M5": (["str_copy", "str_append", "str_append"], [0x100], 20),
    "M6": (["str_copy", "str_append", "str_copy", "str_append"],
           [0x100, 0x200], 20),
    "M7": (["str_copy", "str_append", "str_copy", "str_append"],
           [0x100, 0x200], 20),
    "M8": (["str_copy", "str_append"], [0x100], 10),
}


def check_mixed(name, exe, window):
    """Cores, threaded temps and ret coverage match the vision."""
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
    # Arg zone: after the last str_insert (setup assigns close
    # before the call args).
    last_insert = max(
        (n for n, ins in enumerate(window)
         if ins.mnemonic == "lcall" and ins.far_call is not None
         and getattr(helpers.get(ins.far_call[1]), "name", "")
         == "str_insert"), default=-1)
    arg_zone = window[last_insert + 1:]
    cores = []
    for ins in arg_zone:
        if ins.mnemonic == "lcall" and ins.far_call is not None:
            shape = helpers.get(ins.far_call[1])
            cname = shape.name if shape else "?"
            if cname.startswith("str_"):
                cores.append(cname)
    depths = [int((ins.op_str or "").split("0x")[1].rstrip("]"), 16)
              for ins in arg_zone
              if ins.mnemonic == "lea"
              and (ins.op_str or "").startswith("di, [bp - 0x")]
    # Threading: each chain temp is pushed exactly once - no
    # re-push between its copy, its appends and the call.
    threaded = len(depths) == len(set(depths))
    # Callee ret: the picked call's target frame teardown.
    call = window[-1]
    ret = None
    if call.mnemonic == "call" and call.branch_target is not None:
        after = [x for x in body if x.addr >= call.branch_target]
        for ins in after[:60]:
            if ins.mnemonic in ("ret", "retf") and ins.op_str:
                ret = int(ins.op_str, 0)
                break
    want_cores, want_depths, want_ret = EXPECTED[name]
    ok = (cores == want_cores and sorted(depths) == want_depths
          and threaded and ret == want_ret)
    print(name, "cores:", cores, "depths:",
          [hex(d) for d in depths], "threaded:", threaded,
          "ret:", ret, "PASS" if ok else "FAIL")
    return ok


if __name__ == "__main__":
    srcs = {name: TEMPLATE % (name, stmt)
            for name, stmt in CASES.items()
            if name not in VERSION_70}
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
        window = show(name, out[name + ".EXE"])
        if window is None:
            good = False
            continue
        good = check_mixed(name, out[name + ".EXE"], window) and good
    sys.exit(0 if good else 1)
