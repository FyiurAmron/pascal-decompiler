import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import dosbox  # noqa: E402
from samples import PROGRAMS, UNITS  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def fixture_bytes():
    return lambda sub, name: (FIXTURES / sub / name).read_bytes()


@pytest.fixture(scope="session", params=["7.0", "5.5"])
def tp(request):
    """(version, {file: bytes}) with every sample program and unit compiled by that compiler."""
    v = request.param
    if dosbox.compiler_dir(v) is None or dosbox.dosbox_cmd() is None:
        pytest.skip(f"DOSBox-X and/or Turbo Pascal {v} compiler not available "
                    f"(tools/extract_bpo70.sh, tools/extract_bpo701.sh, tools/fetch_tp55.sh)")
    srcs = {k: d[v] for k, d in {**PROGRAMS, **UNITS}.items()}
    return v, dosbox.compile_all(v, srcs)
