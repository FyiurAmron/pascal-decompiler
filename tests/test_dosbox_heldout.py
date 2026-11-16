"""Held-out synthetic solver proof ($D- line counts included).

Fresh units the checksum fit never saw (new names, unseen combinations,
multi-param, mixed const+proc, empty with blank): reconstruct_solved must
return byte-identical sources (strict zero diffs, asserted inside). Covers
$D- blank padding, section condense, length collisions, and the
no-tunables path. H6 ($D+) asserts checksum-correctness only (absolute
line tables stay open per TODO). H7 pins a ^T type through the
closed-form fast path.
"""
import emu
import pytest

pytestmark = [pytest.mark.dosbox, pytest.mark.slow]


def _require_70():
    if emu.compiler_dir("7.0") is None or emu.dosbox_cmd() is None:
        pytest.skip("DOSBox-X and/or Turbo Pascal 7.0 compiler not available")


def _u(uname, iface, impl=""):
    return "unit %s;\n{$D-}\ninterface\n%s\nimplementation\n%s\nend.\n" % (
        uname, iface, impl)


def _p(uname, *hs):
    return _u(uname, "\n".join(h + ";" for h in hs),
              "\n".join(h + ";\nbegin\nend;" for h in hs))


CASES = {
    "H1": _p("H1", "procedure X(ABCDE: Byte)", "procedure Y(ABC: Byte)"),
    "H2": _p("H2", "procedure M(ABCD: Byte)", "procedure N(AB: Byte)",
             "procedure O(ABCDEF: Byte)"),
    "H3": _p("H3", "procedure P(A: Byte; BB: Byte; CCC: Byte)",
             "procedure Q(D: Byte)"),
    "H4": _u("H4", "const A = 1;\nprocedure P(ABCDE: Byte);\n"
                  "procedure Q(FG: Byte);",
             "procedure P(ABCDE: Byte);\nbegin\nend;\n"
             "procedure Q(FG: Byte);\nbegin\nend;"),
    "H5": _u("H5", "", ""),
    "H6": ("unit H6;\n{$D+}\ninterface\nprocedure X(ABCDE: Byte);\n"
           "procedure Y(ABC: Byte);\nimplementation\n"
           "procedure X(ABCDE: Byte);\nbegin\nend;\n"
           "procedure Y(ABC: Byte);\nbegin\nend;\nend.\n"),
    "H7": ("unit H7;\n{$D-}\ninterface\ntype\n"
           "TextBuf = array[0..127] of Char;\n"
           "R = record\n BufPtr: ^TextBuf;\nend;\n\n"
           "procedure P(ABCDE: Byte);\nprocedure Q(FG: Byte);\n\n"
           "implementation\nprocedure P(ABCDE: Byte);\nbegin\nend;\n"
           "procedure Q(FG: Byte);\nbegin\nend;\nend.\n"),
}


def test_heldout_solved_units_byte_perfect():
    _require_70()
    from tpdecomp import tpu_solver as S
    out = emu.compile_all("7.0", CASES, timeout=600)
    for k in sorted(CASES):
        blob = out.get(k + ".TPU")
        assert blob is not None, out.get(k + ".LOG", b"")[-400:]
        S.reconstruct_solved(blob, k + ".TPU", None, budget_s=300)
