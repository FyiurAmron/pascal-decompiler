"""DOSEMU2 backend produces byte-identical outputs to DOSBox-X.

Skipped when dosemu is not installed. DOSEMU2 runs JIT, no KVM needed.
"""

import datetime

import emu
import pytest

pytestmark = [pytest.mark.dosbox, pytest.mark.slow]

UNIT = "unit U1;\ninterface\nvar A: Integer;\nimplementation\nend.\n"
PROG = "program P1;\nbegin\nend.\n"
BAD = "unit U2 BROKEN {;\n"
PIN = datetime.datetime(1992, 1, 1, 12, 0, 0)


def _compile():
    return emu.compile_all("7.0", {"U1": UNIT, "P1": PROG, "U2": BAD}, timeout=300,
                              mtimes={"U1": PIN, "P1": PIN, "U2": PIN})


def test_dosemu_matches_dosbox(monkeypatch):
    if emu.dosemu_cmd() is None:
        pytest.skip("dosemu not installed")
    monkeypatch.setenv("TPDECOMP_EMU", "dosemu")
    emu_out = _compile()
    monkeypatch.setenv("TPDECOMP_EMU", "dosbox")
    box_out = _compile()
    assert sorted(emu_out) == sorted(box_out) == ["P1.EXE", "U1.TPU", "U2.LOG"]
    for key in emu_out:
        assert emu_out[key] == box_out[key], key
