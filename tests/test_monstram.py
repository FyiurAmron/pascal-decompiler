"""MONSTRAM.EXE: minimal MONSTRA link (main calls WSTEP, nothing else).

Control experiment for the TPU-lift question: the MONSTRA bytes linked
here are the same unit BOMBKI lifts to pure Pascal, but this main
touches no globals, so the unit-anchored fallback models the unit
spans' own refs and the unit lifts the same way (see
docs/analysis-log.md 2026-11-05). TPU names resolve and main reaches
WSTEP.
"""
from helpers import corpus, game_data
from tpdecomp.mz import parse_mz
from tpdecomp.project import reconstruct_bundle
from tpdecomp.reconstruct import code_ratio
from tpdecomp.tpunames import match_tpu_units


def _data():
    return game_data("MONSTRAM.EXE")


def _bundle():
    return reconstruct_bundle(_data(), "MONSTRAM.EXE",
                              tpu_dir=corpus("BOMBKI"))


def test_monstram_bundle_wires_wstep_through():
    """TPU names resolve; main calls the resolved WSTEP entry."""
    bundle = _bundle()
    assert "MONSTRA.PAS" in bundle
    assert "WSTEP" in bundle["MONSTRA.PAS"]
    assert "WSTEP" in bundle["MONSTRAM.PAS"]


def test_monstram_tpu_names_cover_block_zero():
    """The lone block-0 cluster names its vars (link drops the rest)."""
    monstra = _bundle()["MONSTRA.PAS"]
    for name in ("MAXE", "JAMNIK", "OWCZAREK", "SPANIEL", "PUDEL",
                 "PIESEK", "TAKSOWKARZ", "SPRZEDAWCA", "ZAMIATACZ"):
        assert name in monstra
    assert "GRUBAS" not in monstra
    assert "SILNY" not in monstra


def test_monstram_monstra_lifts_to_pure_pascal():
    """The unit decodes without main-anchored globals: zero asm, zero gotos."""
    import re
    monstra = _bundle()["MONSTRA.PAS"]
    assert code_ratio(monstra)[1] == 0
    assert not re.findall(r"\bgoto L[0-9A-F]{4};", monstra)
    assert "procedure WSTEP;" in monstra
    assert "ClrScr;" in monstra


def test_monstram_main_calls_wstep_as_pascal():
    """The single main statement converts once the callee decodes."""
    main = _bundle()["MONSTRAM.PAS"]
    assert code_ratio(main)[1] == 0
    assert "WSTEP;" in main


def test_monstram_monstra_is_bombki_monstra_bytes():
    """Para 3 matches MONSTRA.TPU whole: the same bytes BOMBKI lifts."""
    mz = parse_mz(_data())
    units = {0x0003: (0x0003 * 16, 0x0003 * 16 + 1200)}
    matches = match_tpu_units(bytes(mz.image), mz.reloc_linear(), units,
                              corpus("BOMBKI"))
    assert matches[0x0003].unit_name == "MONSTRA"
    assert matches[0x0003].coverage == 1.0
