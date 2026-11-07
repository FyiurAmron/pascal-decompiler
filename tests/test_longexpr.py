"""Piece-wise LongInt chains (probe LONGEXPR battery vectors).

Each vector is the exact statement window TPC 7.01 emits for
the case source (see build/tmp/longexpr_bank.txt provenance
in probes/py/longexpr_probe.py); data layout is the shared
template (I/J/G/H Integer at 0x50/0x52/0x54/0x56, W Word at
0x58, B/B2 Byte at 0x5a/0x5b, L LongInt at 0x5c, Random at
0x580). Matcher tests pin tree shapes; row tests pin the
rendered statements; the decline test pins full-long
stores (another family owns them).
"""
import pytest

from tpdecomp.disasm import disassemble, long_expr_chain
from tpdecomp.helpers import HelperShape
from tpdecomp.unit_reconstruct import _SpanCtx, _span_shapes

VARS = {0x50: ("I", "integer"), 0x52: ("J", "integer"),
        0x54: ("G", "integer"), 0x56: ("H", "integer"),
        0x58: ("W", "word"), 0x5A: ("B", "byte"),
        0x5B: ("B2", "byte"), 0x5C: ("L", "longint")}
HELPERS = {0x580: HelperShape("random_limit", 0, False, "")}

# name -> (base, statement-window hex).
VECTORS = {
    # I := I - 250 + Random(50) - 5 * ShortInt(B);
    "L01": (0x3C,
            "a05a00988bf0d1e0d1e001f0995250b83200509a8005080031d2"
            "8bc88bdaa150002dfa009903c113d3595b2bc11bd3a35000"),
    # I := I - 250 + Random(50) + 1 - 5 * ShortInt(B);
    "L02": (0x3C,
            "a05a00988bf0d1e0d1e001f0995250b83200509a8005090031d2"
            "8bc88bdaa150002dfa009903c113d305010083d200595b2bc11bd"
            "3a35000"),
    # I := I - 250 + Random(50) + 20 - 5 * ShortInt(B);
    "L03": (0x3C,
            "a05a00988bf0d1e0d1e001f0995250b83200509a8005090031d2"
            "8bc88bdaa150002dfa009903c113d305140083d200595b2bc11bd"
            "3a35000"),
    # I := I + Random(10) - 3 * B - 4 * B2;
    "L04": (0x3C,
            "a05b0030e4d1e0d1e0995250a05a0030e48bf0d1e001f0995250"
            "b80a00509a8005090031d28bc88bdaa150009903c113d3595b2b"
            "c11bd3595b2bc11bd3a35000"),
    # I := 1000 - (I + Random(5));
    "L05": (0x3C,
            "b80500509a8005080031d28bc88bdaa150009903c113d38bc88b"
            "dab8e80331d22bc11bd3a35000"),
    # I := I - 250 + Random(G) - 5 * ShortInt(B);
    "L06": (0x3C,
            "a05a00988bf0d1e0d1e001f0995250ff3654009a8005080031d2"
            "8bc88bdaa150002dfa009903c113d3595b2bc11bd3a35000"),
    # I := I + W + Random(5);
    "L07": (0x3C,
            "b80500509a8005080031d25250a1580031d28bc88bdaa1500099"
            "03c113d3595b03c113d3a35000"),
    # I := G - ((I + Random(5)) - H);
    "L08": (0x3C,
            "a15600995250b80500509a8005080031d28bc88bdaa150009903"
            "c113d3595b2bc11bd38bc88bdaa15400992bc11bd3a35000"),
    # I := Random(10) - I;
    "L09": (0x3C,
            "a15000995250b80a00509a8005070031d2595b2bc11bd3a3500"
            "0"),
    # I := I + Random(10);
    "L10": (0x3C,
            "b80a00509a8005070031d28bc88bdaa150009903c113d3a3500"
            "0"),
    # I := I + 250 - Random(5);
    "L11": (0x3C,
            "b80500509a8005070031d28bc88bdaa1500005fa00992bc11bd3"
            "a35000"),
    # L := I + Random(5); (full-long store: declines)
    "L12": (0x3C,
            "b80500509a8005070031d28bc88bdaa150009903c113d3a35c0"
            "089165e00"),
    # I := I - Random(5) - 250;
    "L13": (0x3C,
            "b80500509a8005070031d28bc88bdaa15000992bc11bd32dfa00"
            "83da00a35000"),
    # W := I + Random(5);
    "L14": (0x3C,
            "b80500509a8005070031d28bc88bdaa150009903c113d3a3580"
            "0"),
    # I := I + Random(10) - 5 * B;
    "L15": (0x3C,
            "a05a0030e48bf0d1e0d1e001f0995250b80a00509a800508003"
            "1d28bc88bdaa150009903c113d3595b2bc11bd3a35000"),
    # I := I + Random(10) - 2 * B;
    "L16": (0x3C,
            "a05a0030e4d1e0995250b80a00509a8005080031d28bc88bdaa"
            "150009903c113d3595b2bc11bd3a35000"),
    # I := -1000 - (I + Random(5));
    "L17": (0x3C,
            "b80500509a8005080031d28bc88bdaa150009903c113d38bc88b"
            "dab818fcbaffff2bc11bd3a35000"),
    # I := (G + Random(7)) - ((I + Random(5)) - H);
    "L18": (0x3C,
            "a15600995250b80500509a8005090031d28bc88bdaa150009903"
            "c113d3595b2bc11bd35250b80700509a8005090031d28bc88bda"
            "a154009903c113d3595b2bc11bd3a35000"),
    # I := I + IOResult + Random(5); (helper 16-bit fold)
    "L19": (0x3C,
            "b80500509a8005070031d28bc88bda9a8a02070003065000990"
            "3c113d3a35000"),
    # I := I + FW(5) + Random(5); (near Word call)
    "L20": (0x5A,
            "b80500509a80050a0031d25250b8050050e892ff31d28bc88bd"
            "aa150009903c113d3595b03c113d3a35000"),
    # I := I + FI(5) + Random(5); (call 16-bit fold)
    "L21": (0x5A,
            "b80500509a8005090031d25250b8050050e892ff03065000995"
            "95b03c113d3a35000"),
    # I := I + FF(5) + Random(5); (manual-far Word call)
    "L22": (0x5A,
            "b80500509a80050a0031d25250b80500500ee891ff31d28bc88b"
            "daa150009903c113d3595b03c113d3a35000"),
    # I := I + FZ + Random(5); (zero-arg Word call)
    "L23": (0x56,
            "b80500509a8005090031d25250e89aff31d28bc88bdaa150009"
            "903c113d3595b03c113d3a35000"),
    # L := FI(5) + Random(5); (Integer call + cwd leaf)
    "L24": (0x5A,
            "b80500509a8005090031d25250b8050050e892ff99595b03c11"
            "3d3a35c00"),
    # I := I + Random(G + 5); (computed limit)
    "L25": (0x3C,
            "a15400050500509a8005070031d28bc88bdaa150009903c11"
            "3d3a35000"),
    # I := I - (Random(20) + 20); (16-bit addend group)
    "L26": (0x3C,
            "b81400509a8005070005140031d28bc88bdaa15000992bc11b"
            "d3a35000"),
    # I := FI(5) - I + Random(5); (sub fold)
    "L27": (0x5A,
            "b80500509a8005090031d25250b8050050e892ff2b06500099"
            "595b03c113d3a35000"),
    # I := IOResult + I + Random(5); (L19 commuted: identical bytes)
    "L28": (0x3C,
            "b80500509a8005070031d28bc88bda9a8a0207000306500099"
            "03c113d3a35000"),
    # I := FI(5) + I + Random(5); (L21 commuted: identical bytes)
    "L29": (0x5A,
            "b80500509a8005090031d25250b8050050e892ff0306500099"
            "595b03c113d3a35000"),
}

# name -> rendered statement (row level). Composite operands
# parenthesize minimally: L08/L18 drop the source's redundant
# inner parens (same left-assoc tree, same bytes).
RENDERED = {
    "L01": "  I := I - 250 + Random(50) - 5 * ShortInt(B);",
    "L02": "  I := I - 250 + Random(50) + 1 - 5 * ShortInt(B);",
    "L03": "  I := I - 250 + Random(50) + 20 - 5 * ShortInt(B);",
    "L04": "  I := I + Random(10) - 3 * B - 4 * B2;",
    "L05": "  I := 1000 - (I + Random(5));",
    "L06": "  I := I - 250 + Random(G) - 5 * ShortInt(B);",
    "L07": "  I := I + W + Random(5);",
    "L08": "  I := G - (I + Random(5) - H);",
    "L09": "  I := Random(10) - I;",
    "L10": "  I := I + Random(10);",
    "L11": "  I := I + 250 - Random(5);",
    "L13": "  I := I - Random(5) - 250;",
    "L14": "  W := I + Random(5);",
    "L15": "  I := I + Random(10) - 5 * B;",
    "L16": "  I := I + Random(10) - 2 * B;",
    "L17": "  I := -1000 - (I + Random(5));",
    "L18": "  I := G + Random(7) - (I + Random(5) - H);",
    "L25": "  I := I + Random(G + 5);",
    "L26": "  I := I - (Random(20) + 20);",
}

DECLINES = ("L12",)


def _insns(name):
    base, blob = VECTORS[name]
    return disassemble(bytes.fromhex(blob), base, set())


def _ctx(variables, spans, entries=None, params=None, results=None,
         helpers=None):
    base = spans[-1]
    return _SpanCtx(
        dict(helpers or HELPERS), dict(variables), "", {}, (), (),
        tuple(spans),
        {-1: dict(entries or {})}, {-1: dict(entries or {})}, {},
        None, -1, base, base + 0x200, {}, {},
        params=dict(params or {}), results=dict(results or {}),
        slots=())


def test_chain_trees():
    """Matcher trees nest bin/adj over the leaf facts."""
    got = long_expr_chain(_insns("L10"), 0, HELPERS)
    assert got is not None
    dst, tree, length = got
    assert dst == 0x50
    assert tree == ("bin", "+",
                    ("mem", 0x50, "", 0, "cwd"),
                    ("random", "imm", 10, 0, 0, 0))
    assert length == len(VECTORS["L10"][1]) // 2
    got = long_expr_chain(_insns("L05"), 0, HELPERS)
    assert got is not None
    assert got[1] == ("bin", "-",
                      ("const", 1000),
                      ("bin", "+",
                       ("mem", 0x50, "", 0, "cwd"),
                       ("random", "imm", 5, 0, 0, 0)))
    got = long_expr_chain(_insns("L18"), 0, HELPERS)
    assert got is not None
    assert got[1] == (
        "bin", "-",
        ("bin", "+",
         ("mem", 0x54, "", 0, "cwd"),
         ("random", "imm", 7, 0, 0, 0)),
        ("bin", "-",
         ("bin", "+",
          ("mem", 0x50, "", 0, "cwd"),
          ("random", "imm", 5, 0, 0, 0)),
         ("mem", 0x56, "", 0, "cwd")))
    got = long_expr_chain(_insns("L25"), 0, HELPERS)
    assert got is not None
    assert got[1] == ("bin", "+",
                      ("mem", 0x50, "", 0, "cwd"),
                      ("random", "mem", 0x54, 0, 5, 0))
    got = long_expr_chain(_insns("L26"), 0, HELPERS)
    assert got is not None
    assert got[1] == ("bin", "-",
                      ("mem", 0x50, "", 0, "cwd"),
                      ("random", "imm", 20, 0, 0, 20))


@pytest.mark.parametrize("name", sorted(RENDERED))
def test_chain_renders(name):
    """Row renders each banked chain to its source statement."""
    base = VECTORS[name][0]
    ctx = _ctx(VARS, (base,))
    shapes = _span_shapes(_insns(name), ctx)
    assert shapes is not None
    assert shapes.flats[base][1] == [RENDERED[name]]


@pytest.mark.parametrize("name", DECLINES)
def test_chain_declines(name):
    """Full-long stores stay out (another family owns them)."""
    assert long_expr_chain(_insns(name), 0, HELPERS) is None
    base = VECTORS[name][0]
    ctx = _ctx(VARS, (base,))
    shapes = _span_shapes(_insns(name), ctx)
    assert shapes is not None
    assert shapes.flats == {}


@pytest.mark.parametrize("name", ["L19", "L28"])
def test_chain_helper_fold(name):
    """IOResult folds a 16-bit side before the late cwd (L19/L28).

    The helper call renders canonically; the fold evaluates
    the call first, so the commuted L28 source shares L19's
    bytes and render.
    """
    helpers = dict(HELPERS)
    helpers[0x28A] = HelperShape("ioresult", 0, False, "")
    got = long_expr_chain(_insns(name), 0, helpers)
    assert got is not None
    assert got[1] == ("bin", "+",
                      ("bin", "+", ("helpercall", "IOResult"),
                       ("fmem", 0x50)),
                      ("random", "imm", 5, 0, 0, 0))
    base = VECTORS[name][0]
    ctx = _ctx(VARS, (base,), helpers=helpers)
    shapes = _span_shapes(_insns(name), ctx)
    assert shapes is not None
    assert shapes.flats[base][1] == \
        ["  I := IOResult + I + Random(5);"]


def test_chain_fold_commutes():
    """Call-first folds share bytes in either source order (L28/L29).

    TPC evaluates the call before the mem side regardless of
    spelling, so the eval-order render rebuilds byte-identical.
    """
    assert VECTORS["L28"][1] == VECTORS["L19"][1]
    assert VECTORS["L29"][1] == VECTORS["L21"][1]


def _func_ctx(base, cname, slots, result):
    from tpdecomp.reconstruct import ParamSlot
    made = tuple(ParamSlot(*slot) for slot in slots)
    return _ctx(VARS, (0, base), entries={0: cname},
                params={0: made}, results={0: result})


@pytest.mark.parametrize("name,cname,slots,result,line", [
    ("L20", "FW", [(4, 2, False, "Word", None)], "Word",
     "  I := I + FW(5) + Random(5);"),
    ("L22", "FF", [(6, 2, False, "Word", None)], "Word",
     "  I := I + FF(5) + Random(5);"),
    ("L23", "FZ", [], "Word",
     "  I := I + FZ + Random(5);"),
    ("L21", "FI", [(4, 2, False, "Word", None)], "Integer",
     "  I := FI(5) + I + Random(5);"),
    ("L27", "FI", [(4, 2, False, "Word", None)], "Integer",
     "  I := FI(5) - I + Random(5);"),
    ("L29", "FI", [(4, 2, False, "Word", None)], "Integer",
     "  I := FI(5) + I + Random(5);"),
])
def test_chain_value_calls(name, cname, slots, result, line):
    """Value calls compose like Random (near, manual-far, bare, folds)."""
    base = VECTORS[name][0]
    ctx = _func_ctx(base, cname, slots, result)
    shapes = _span_shapes(_insns(name), ctx)
    assert shapes is not None
    assert shapes.flats[base][1] == [line]


def test_chain_integer_call_leaf():
    """An Integer call widened solo composes (L24 under Word dst).

    L24's own destination is LongInt (the row declines it),
    but the call+cwd leaf is real: under a hypothetical Word
    destination the same bytes convert, proving the leaf.
    """
    base = VECTORS["L24"][0]
    variables = dict(VARS)
    variables[0x5C] = ("W2", "word")
    ctx = _func_ctx(base, "FI", [(4, 2, False, "Word", None)],
                    "Integer")
    ctx.variables.update(variables)
    shapes = _span_shapes(_insns("L24"), ctx)
    assert shapes is not None
    assert shapes.flats[base][1] == ["  W2 := FI(5) + Random(5);"]


def test_chain_smierc_island():
    """The SMIERC island folds to its vision line (PRZEDM.TPU)."""
    blob = ("a0de00988bf0d1e0d1e001f0995250b83200509a47515109"
            "31d28bc88bdaa156002dfa009903c113d3595b2bc11bd3a356"
            "00")
    insns = disassemble(bytes.fromhex(blob), 0xB89, set())
    helpers = {0x5147: HelperShape("random_limit", 0, False, "")}
    got = long_expr_chain(insns, 0, helpers)
    assert got is not None
    dst, tree, length = got
    assert dst == 0x56
    assert length == len(blob) // 2
    assert tree == (
        "bin", "-",
        ("bin", "+",
         ("mem", 0x56, "-", 250, "cwd"),
         ("random", "imm", 50, 0, 0, 0)),
        ("byteprod", 0xDE, 5, True))
