import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import emu  # noqa: E402
from samples import PROGRAMS, UNITS  # noqa: E402
from helpers import game_data  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def fixture_bytes():
    return lambda sub, name: (FIXTURES / sub / name).read_bytes()


@pytest.fixture(scope="session")
def bombki_data():
    """Raw BOMBKI.EXE bytes, read once per session."""
    return game_data("BOMBKI.EXE")


@pytest.fixture(scope="session")
def bombki_bundle(bombki_data):
    """Default BOMBKI project bundle, built once per session.

    Read-only sharing: no test mutates it (the determinism
    test keeps its own local builds by design).
    """
    from tpdecomp.project import reconstruct_bundle
    return reconstruct_bundle(bombki_data, "BOMBKI.EXE")


@pytest.fixture(scope="session")
def bombki_tpu_bundle(bombki_data):
    """BOMBKI bundle with TPU names applied, built once per session.

    Read-only sharing: no test mutates it.
    """
    from helpers import corpus
    from tpdecomp.project import reconstruct_bundle
    return reconstruct_bundle(bombki_data, "BOMBKI.EXE",
                              tpu_dir=corpus("BOMBKI"))


@pytest.fixture(scope="session")
def bombki_text(bombki_bundle):
    """BOMBKI's main program as the bundle reconstructs it.

    The single-file output is the bundle's main file (see
    cli._main_program_text): one path, no separate mode.
    """
    return bombki_bundle["BOMBKI.PAS"]


@pytest.fixture(scope="session")
def bombki_analysis(bombki_data):
    """BOMBKI disassembly and analysis, run once per session."""
    from tpdecomp.reconstruct import analyse
    return analyse(bombki_data)


@pytest.fixture(scope="session")
def bombki_segments(bombki_data):
    """BOMBKI segment qualification, run once per session."""
    from tpdecomp.segments import qualify_segments
    return qualify_segments(bombki_data)


@pytest.fixture(scope="session")
def otchlan_data():
    """Raw OTCHLAN.EXE bytes, read once per session."""
    return game_data("OTCHLAN.EXE")


@pytest.fixture(scope="session")
def otchlan_text(otchlan_bundle):
    """OTCHLAN's main program as the bundle reconstructs it (see
    bombki_text)."""
    return otchlan_bundle["OTCHLAN.PAS"]


@pytest.fixture(scope="session")
def otchlan_analysis(otchlan_data):
    """OTCHLAN disassembly and analysis, run once per session."""
    from tpdecomp.reconstruct import analyse
    return analyse(otchlan_data)


@pytest.fixture(scope="session")
def otchlan_segments(otchlan_data):
    """OTCHLAN segment qualification, run once per session."""
    from tpdecomp.segments import qualify_segments
    return qualify_segments(otchlan_data)


@pytest.fixture(scope="session")
def digiwarr_data():
    """Raw DIGIWARR.EXE bytes, read once per session."""
    return game_data("DIGIWARR.EXE")


@pytest.fixture(scope="session")
def digiwarr_analysis(digiwarr_data):
    """DIGIWARR disassembly and analysis, run once per session."""
    from tpdecomp.reconstruct import analyse
    return analyse(digiwarr_data)


@pytest.fixture(scope="session")
def digiwarr_bundle(digiwarr_data):
    """Default DIGIWARR project bundle, built once per session.

    Read-only sharing: no test mutates it.
    """
    from tpdecomp.project import reconstruct_bundle
    return reconstruct_bundle(digiwarr_data, "DIGIWARR.EXE")


@pytest.fixture(scope="session")
def otchlan_bundle(otchlan_data):
    """Default OTCHLAN project bundle, built once per session.

    Read-only sharing: no test mutates it.
    """
    from tpdecomp.project import reconstruct_bundle
    return reconstruct_bundle(otchlan_data, "OTCHLAN.EXE")


@pytest.fixture(scope="session")
def otchlan_census_bundle(otchlan_data):
    """OTCHLAN bundle plus its span census, built once per session.

    Read-only sharing: no test mutates either object. The census
    drive stays serial, so this is a separate build from the
    parallel otchlan_bundle, not a second view of it.
    """
    from tpdecomp.project import reconstruct_bundle
    census: dict = {}
    bundle = reconstruct_bundle(otchlan_data, "OTCHLAN.EXE",
                                census=census)
    return bundle, census


@pytest.fixture(scope="session")
def cracked_data():
    """Raw OTCHLAN.CRACKED.EXE bytes, read once per session."""
    return game_data("OTCHLAN.CRACKED.EXE")


@pytest.fixture(scope="session")
def cracked_bundle(cracked_data):
    """Default cracked-OTCHLAN project bundle, built once per session.

    Read-only sharing: no test mutates it.
    """
    from tpdecomp.project import reconstruct_bundle
    return reconstruct_bundle(cracked_data, "OTCHLAN.CRACKED.EXE")


@pytest.fixture(scope="session", params=["7.0", "5.5"])
def tp(request):
    """(version, {file: bytes}) with every sample program and unit compiled by that compiler."""
    v = request.param
    if emu.compiler_dir(v) is None or emu.dosbox_cmd() is None:
        pytest.skip(f"DOSBox-X and/or Turbo Pascal {v} compiler not available "
                    f"(tools/extract_bpo70.sh, tools/extract_bpo701.sh, tools/fetch_tp55.sh)")
    srcs = {k: d[v] for k, d in {**PROGRAMS, **UNITS}.items()}
    return v, emu.compile_all(v, srcs)
