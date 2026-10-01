"""Regenerate tests/fixtures/<tp70|tp55>/ by compiling tests/samples.py with real compilers."""
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / "tests"))
import dosbox  # noqa: E402
from samples import PROGRAMS, UNITS  # noqa: E402

for v, sub in (("7.0", "tp70"), ("5.5", "tp55")):
    if dosbox.compiler_dir(v) is None:
        print("skip", v)
        continue
    out = dosbox.compile_all(v, {k: d[v] for k, d in {**PROGRAMS, **UNITS}.items()})
    d = root / "tests" / "fixtures" / sub
    d.mkdir(parents=True, exist_ok=True)
    for old in d.iterdir():
        old.unlink()
    for k, b in out.items():
        if k.endswith(".LOG"):
            raise SystemExit(f"{v}: {k} failed to compile:\n{b.decode('latin1')}")
        (d / k).write_bytes(b)
    print(v, sorted(out))
