"""Compare pure Python and standalone Rust on `corpus/synthetic`.

    python3 tests/native_corpus/synthetic.py            check every input
    python3 tests/native_corpus/synthetic.py --update   record the findings

`synthetic.json` lists the known directional findings per input. They are
not all regressions: the classifier has no rule for some equivalent forms.
A finding that is not listed fails, and so does a listed one that is gone.

    python3 tests/native_corpus/synthetic.py --link [NAME...]
    python3 tests/native_corpus/synthetic.py --link --update

links the Rust projects with TPC. `SYNTHETIC_JOBS=N` limits the parallel
runs of both sweeps (each link starts an emulator). Every program was built from Pascal, so
the goal is live source that rebuilds the whole EXE exactly.
`synthetic_link.json` lists the programs with something left: whether the
rebuilt EXE is exact, the differing bytes in main, the instructions left in
assembly in each source, and the binaries that the link needs (an OBJ or a
TPU that a source does not mark "never linked") with their linked code
bytes. A binary lifts nothing, so it ranks below any assembly. A project
is worse with more differences, a new binary or more binary bytes. Only at
equal binary bytes is a source with more assembly worse.
"""

from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).parent))
import direction  # noqa: E402
import live_cli  # noqa: E402

ROOT = live_cli.ROOT
CORPUS = ROOT / "corpus/synthetic"
BASELINE = Path(__file__).with_name("synthetic.json")
LINK_BASELINE = Path(__file__).with_name("synthetic_link.json")
DONE = {"exact": True, "diffs": 0, "asm": {}, "binaries": {}}
FAILED = {"exact": False, "diffs": -1, "asm": {}, "binaries": {"?": 0}}


def jobs(default):
    return int(os.environ.get("SYNTHETIC_JOBS") or default)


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
    # Only Rust has to handle the programs in `probes/`.
    names = [name for name in inputs() if not name.startswith("probes/")]
    with ThreadPoolExecutor(jobs(os.cpu_count())) as pool:
        results = pool.map(lambda name: findings(name, work / name), names)
        return {name: found for name, found in zip(names, results) if found}


def link(name, work):
    """Return the open defects of the linked project, or None if there are none."""
    work.mkdir(parents=True)
    environment = {**os.environ, "TPDECOMP_JOBS": "1"}
    result = subprocess.run([live_cli.RUST, str(CORPUS / name), "--no", "-p", str(work)], cwd=ROOT,
                            capture_output=True, timeout=600, env=environment)
    log = (result.stderr + result.stdout).decode("latin1")
    stem = Path(name).stem
    row = re.search(rf"^  {stem}\.PAS +\d+ +\d+ +[\d.]+ +\d+ / +\d+ +0000 +(\d+) ", log, re.M)
    if not (work / f"{stem}.PAS").exists():
        return FAILED
    sources = {path.name: path.read_text("latin1") for path in sorted(work.iterdir()) if path.suffix.upper() == ".PAS"}
    # Audit files (an underscore prefix) never reach the link.
    asm = {name: count for name, text in sources.items() if not name.startswith("_")
           and (count := sum(len(routine.asm) for routine in direction.parse(text)))}
    sizes = {found[1]: found[2] for found in re.finditer(r"^  (\S+) +\S+ +\S+ +\S+ +\S+ / +(\S+) ", log, re.M)}
    binaries = {}
    for binary in linked_binaries(work, sources):
        stem, suffix = binary.rsplit(".", 1)
        size = sizes.get(binary if suffix.upper() == "TPU" else f"{stem}.PAS", "")
        data = (work / binary).read_bytes()
        binaries[binary] = int(size) if size.isdigit() else object_bytes(data) if suffix.upper() == "OBJ" \
            else len(data)
    state = {"exact": "Decompiled byte-perfect." in log, "diffs": int(row[1]) if row else -1,
             "asm": asm, "binaries": binaries}
    return state if state != DONE else None


def object_bytes(data):
    """Total the segment lengths of an OMF object without a linked ledger row."""
    total, at = 0, 0
    while at + 3 <= len(data):
        kind, length = data[at], int.from_bytes(data[at + 1:at + 3], "little")
        if kind in (0x98, 0x99):
            acbp, field = data[at + 3], at + 4 + (3 if data[at + 3] >> 5 == 0 else 0)
            width = 4 if kind == 0x99 else 2
            total += 0x10000 if acbp & 2 else int.from_bytes(data[field:field + width], "little")
        at += 3 + length
    return total


def linked_binaries(work, sources):
    """List the OBJ and TPU files that the link of the project needs."""
    found = []
    for path in sorted(work.iterdir()):
        suffix = path.suffix.upper()
        if path.name.startswith("_"):
            # Audit files: the link never receives them.
            continue
        if suffix == ".OBJ":
            directive = re.compile(rf"{{\$L\s+{re.escape(path.name)}\s*}}", re.I)
            owners = [text for text in sources.values() if directive.search(text)]
            # A source that only documents an equivalent unit is not compiled.
            if owners and all("never linked" in text for text in owners):
                continue
        elif suffix != ".TPU":
            continue
        found.append(path.name)
    return found


def link_sweep(work, names=None):
    names = names or [name for name in inputs() if name.endswith(".EXE")]
    with ThreadPoolExecutor(jobs(8)) as pool:
        results = pool.map(lambda name: link(name, work / name), names)
        return {name: state for name, state in zip(names, results) if state}


def link_changes(expected, actual):
    """Report regressions, and improvements that the baseline does not record."""
    def worse(old, new):
        # A project that does not link is worse than any difference.
        diffs = lambda state: float("inf") if state["diffs"] < 0 else state["diffs"]
        if old["exact"] and not new["exact"] or diffs(new) > diffs(old) \
                or not new["binaries"].keys() <= old["binaries"].keys():
            return True
        binary = [sum(state["binaries"].values()) for state in (old, new)]
        if binary[0] != binary[1]:
            return binary[1] > binary[0]
        return any(count > old["asm"].get(file, 0) for file, count in new["asm"].items())

    lines = []
    for name in sorted(expected.keys() | actual.keys()):
        old, new = expected.get(name, DONE), actual.get(name, DONE)
        if old != new:
            lines.append(f"{name}: {'WORSE' if worse(old, new) else 'better'}: {old} -> {new}")
    return lines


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
    if sys.argv[1:2] == ["--link"]:
        names = sys.argv[2:]
        update = names == ["--update"]
        actual = link_sweep(work.resolve(), None if update else names)
        if update:
            rows = ",\n".join(f" {json.dumps(name)}: {json.dumps(state)}" for name, state in actual.items())
            LINK_BASELINE.write_text("{\n" + rows + "\n}\n")
            return 0
        expected = json.loads(LINK_BASELINE.read_text())
        lines = link_changes({name: state for name, state in expected.items() if not names or name in names}, actual)
        print("\n".join(lines) or "no changes")
        return int(bool(lines))
    actual = sweep(work.resolve())
    if sys.argv[1:] == ["--update"]:
        BASELINE.write_text(json.dumps(actual, indent=1) + "\n")
        return 0
    lines = changes(json.loads(BASELINE.read_text()), actual)
    print("\n".join(lines) or "no changes")
    return int(bool(lines))


if __name__ == "__main__":
    sys.exit(main())
