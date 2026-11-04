"""BOMBKI.EXE trivial contract: byte-perfect, pure Pascal, no gotos.

BOMBKI is fully handled, so no case pins live here: the slow
byte-perfection proof sits in test_dosbox_bombki.py, and this module only
checks the output is 100% pure Pascal with zero goto statements.
"""
import re

from tpdecomp.reconstruct import code_ratio

GAME_UNITS = ("BOMBKI.PAS", "TPD0F5D.PAS", "TPD129D.PAS", "TPD1BC4.PAS")
# Demoted stdlib stubs ship their object fallback alongside the Pascal shim;
# game code must never do that.
STUB_OBJECTS = ("_TPD1C0F.OBJ", "_TPD1C71.OBJ")


def test_bombki_decompiles_to_pure_pascal(bombki_bundle):
    """Every game unit is pure Pascal: zero asm lines, zero object files."""
    bundle = bombki_bundle
    for name in GAME_UNITS:
        assert name in bundle, name
        pascal, asm = code_ratio(bundle[name])
        assert pascal > 0 and asm == 0, name
    for name, text in bundle.items():
        if name.endswith(".PAS"):
            assert code_ratio(text)[1] == 0, name
    objects = {name for name in bundle if name.endswith(".OBJ")}
    assert objects <= set(STUB_OBJECTS), objects


def test_bombki_has_no_gotos(bombki_bundle, bombki_text):
    """No goto statements anywhere in the reconstructed sources."""
    def count(text):
        return len(re.findall(r"\bgoto L[0-9A-F]{4};", text))

    assert count(bombki_bundle["BOMBKI.PAS"]) == 0
    assert count(bombki_text) == 0
    for name, text in bombki_bundle.items():
        if name.endswith(".PAS") and name != "BOMBKI.PAS":
            assert count(text) == 0, name
