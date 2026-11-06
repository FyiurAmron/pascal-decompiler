"""DOSBox-X byte-perfection contract over BOMBKI.EXE reconstruction."""
from pathlib import Path

import pytest

from helpers import assert_byte_perfect

pytestmark = [pytest.mark.dosbox, pytest.mark.slow]


def test_bombki_bundle_is_byte_perfect():
    """The rebuilt bundle links back to the identical file."""
    assert_byte_perfect("BOMBKI.EXE")


def test_bombki_tpu_names_stay_byte_perfect():
    """TPU symbol names change no linked byte."""
    assert_byte_perfect("BOMBKI.EXE",
                        tpu_dir=Path(__file__).parent / "BOMBKI")


def test_bombki_tpu_units_list_segment_rows():
    """TPU-named units duplicate their linked segments as bare-stem rows."""
    from tpdecomp.ledger import link_ledger_with_image
    from tpdecomp.project import reconstruct_bundle
    from helpers import game_data
    data = game_data("BOMBKI.EXE")
    bundle = reconstruct_bundle(data, "BOMBKI.EXE",
                                tpu_dir=Path(__file__).parent / "BOMBKI")
    rows, _, note, _, _ = link_ledger_with_image(data, bundle)
    if rows is None:
        pytest.skip(note)
    by_name = {row.filename: row for row in rows}
    for stem in ("PRZEDM", "MONSTRA", "SWIAT"):
        src = by_name[stem + ".PAS"]
        assert src.orig_size is not None
        assert src.content_diffs == 0
        dup = by_name[stem + ".TPU"]
        assert (dup.orig_size, dup.linked_size, dup.linked_para,
                dup.content_diffs, dup.orig_relocs,
                dup.new_relocs) == (src.orig_size, src.linked_size,
                                    src.linked_para, src.content_diffs,
                                    src.orig_relocs, src.new_relocs)
