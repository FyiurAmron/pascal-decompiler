"""DOSBox-X byte-perfection contract over MONSTRAM.EXE reconstruction."""

import pytest

import dosbox
from helpers import corpus, game_data

pytestmark = [pytest.mark.dosbox, pytest.mark.slow]


def _assert_monstram_byte_perfect(tpu_dir=None):
    if dosbox.compiler_dir("7.01") is None or dosbox.dosbox_cmd() is None:
        pytest.skip("DOSBox-X and/or Turbo Pascal 7.01 compiler not available")
    from tpdecomp.project import link_objects, reconstruct_bundle
    raw = game_data("MONSTRAM.EXE")
    bundle = reconstruct_bundle(raw, "MONSTRAM.EXE", tpu_dir=tpu_dir)
    sources = {filename[:-4]: contents
               for filename, contents in bundle.items()
               if filename.endswith(".PAS")}
    output = dosbox.compile_make("7.01", sources, "MONSTRAM",
                                 objects=link_objects(bundle))
    assert "MONSTRAM.EXE" in output, (
        f"MONSTRAM.EXE did not compile with TP 7.01: "
        f"{output.get('MONSTRAM.LOG', b'')!r}")
    assert output["MONSTRAM.EXE"] == raw


def test_monstram_bundle_is_byte_perfect():
    """The rebuilt bundle links back to the identical file."""
    _assert_monstram_byte_perfect()


def test_monstram_tpu_names_stay_byte_perfect():
    """TPU symbol names change no linked byte."""
    _assert_monstram_byte_perfect(tpu_dir=corpus("BOMBKI"))
