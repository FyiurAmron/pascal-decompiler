"""Compare pure Python and standalone Rust on `corpus/synthetic`.

    python3 tests/native_corpus/synthetic.py            check every input
    python3 tests/native_corpus/synthetic.py --update   record the findings

`synthetic.json` lists the known directional findings per input. They are
not all regressions: the classifier has no rule for some equivalent forms.
A finding that is not listed fails, and so does a listed one that is gone.
"""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).parent))
import direction  # noqa: E402
import live_cli  # noqa: E402

ROOT = live_cli.ROOT
CORPUS = ROOT / "corpus/synthetic"
BASELINE = Path(__file__).with_name("synthetic.json")


def inputs():
    return sorted(str(path.relative_to(CORPUS)) for path in CORPUS.rglob("*")
                  if path.suffix in (".EXE", ".TPU"))


def run(command, name, work, main_only=False):
    """Return the exit status and the output files."""
    work.mkdir(parents=True)
    options = ["-m", "-o", str(work / "MAIN.PAS")] if main_only else [
        "--no", "--no-solve", "--no-ledger", "-p", str(work)]
    environment = {**os.environ, "TPDECOMP_RUST": "0", "TPDECOMP_JOBS": "1"}
    result = subprocess.run([*command, str(CORPUS / name), *options], cwd=ROOT,
                            capture_output=True, timeout=300, env=environment)
    return result.returncode, {path.name: path.read_bytes() for path in work.iterdir()}


def findings(name, work):
    """List every way in which the Rust output may be worse."""
    commands = {"py": [sys.executable, "de.py"], "rs": [live_cli.RUST]}
    found = []
    if name.endswith(".EXE"):
        status = {side: run(command, name, work / f"main-{side}", True)[0]
                  for side, command in commands.items()}
        if status["rs"] and not status["py"]:
            found.append("main only: Rust failed")
    sides = {side: run(command, name, work / side) for side, command in commands.items()}
    (py_status, py), (rs_status, rs) = sides["py"], sides["rs"]
    if py_status:
        return found
    if rs_status:
        return found + ["project: Rust failed"]
    companions = live_cli.system_companions((py, rs))
    for file in sorted(py.keys() | rs.keys()):
        if py.get(file) == rs.get(file) or file.rsplit(".", 1)[0] in companions:
            continue
        if file not in rs:
            found.append(f"{file}: only Python")
        elif file in py and file.endswith(".PAS"):
            worse = direction.compare(py[file].decode("latin1"), rs[file].decode("latin1"), companions)[1]
            found += [f"{file}: {item}" for item in worse]
    return found


def sweep(work):
    names = inputs()
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        results = pool.map(lambda name: findings(name, work / name), names)
        return {name: found for name, found in zip(names, results) if found}


def changes(expected, actual):
    lines = []
    for name in sorted(expected.keys() | actual.keys()):
        old, new = expected.get(name, []), actual.get(name, [])
        lines += [f"{name}: new: {item}" for item in new if item not in old]
        lines += [f"{name}: gone: {item}" for item in old if item not in new]
    return lines


def main():
    os.chdir(ROOT)
    work = live_cli.capture_directory()
    actual = sweep(work.resolve())
    if sys.argv[1:] == ["--update"]:
        BASELINE.write_text(json.dumps(actual, indent=1) + "\n")
        return 0
    lines = changes(json.loads(BASELINE.read_text()), actual)
    print("\n".join(lines) or "no changes")
    return int(bool(lines))


if __name__ == "__main__":
    sys.exit(main())
