"""DOSBox-X byte-perfection contract over BOMBKI.EXE reconstruction."""
import pytest

from helpers import assert_byte_perfect

pytestmark = [pytest.mark.dosbox, pytest.mark.slow]


def test_bombki_bundle_is_byte_perfect():
    """The rebuilt bundle links back to the identical file."""
    assert_byte_perfect("BOMBKI.EXE")
