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

    python3 tests/native_corpus/synthetic.py --tp5 [NAME...]
    python3 tests/native_corpus/synthetic.py --tp5 --update

runs the Turbo Pascal 5.0 and 5.5 programs of `probes`, which the other sweeps
leave out. `synthetic_tp5.json` lists every program: the CLI exit status,
the Pascal and assembly lines of the main program and of the units
(`inline` counts as assembly), the far calls that the sources drop because
`inline` cannot relocate them, whether the same TPC compiles the project as
emitted, and whether the result equals the input. The sources are compiled
here, so neither the ledger table nor its absence matters. The compiler
runs in the static runner of `TPDECOMP_STATIC_DIR` or in emu2.
"""

from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).parent))
import direction  # noqa: E402
import live_cli  # noqa: E402

ROOT = live_cli.ROOT
sys.path.insert(0, str(ROOT))
from tpdecomp import cli, emu  # noqa: E402
from tpdecomp.toolchain import file_sha  # noqa: E402

CORPUS = ROOT / "corpus/synthetic"
BASELINE = Path(__file__).with_name("synthetic.json")
LINK_BASELINE = Path(__file__).with_name("synthetic_link.json")
TP5_BASELINE = Path(__file__).with_name("synthetic_tp5.json")
TP5 = ("probes/5.0", "probes/5.5")
DONE = {"exact": True, "diffs": 0, "asm": {}, "binaries": {}}
FAILED = {"exact": False, "diffs": -1, "asm": {}, "binaries": {"?": 0}}


def jobs(default):
    return int(os.environ.get("SYNTHETIC_JOBS") or default)


def inputs():
    return sorted(str(path.relative_to(CORPUS)) for path in CORPUS.rglob("*")
                  if path.suffix in (".EXE", ".TPU")
                  and not any(path.is_relative_to(CORPUS / group) for group in TP5))


def inputs_tp5():
    return sorted(str(path.relative_to(CORPUS)) for group in TP5 for path in (CORPUS / group).glob("*.EXE"))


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


def compile_tp5(version, sources, main, binaries):
    """Build `main` with TPC 5.0 or 5.5. Return the EXE, or None, and the compiler log.

    `binaries` holds the OBJ and TPU files of the project by file name.
    """
    number = version.replace(".", "")
    compiler = Path(os.environ.get(f"TP{number}_DIR") or ROOT / f"tools/tp{number}").resolve()
    command, environment = tpc_command(compiler, number)
    with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as directory:
        work = Path(directory)
        for file in compiler.iterdir():
            shutil.copy(file, work)
        for name, data in binaries.items():
            (work / name).write_bytes(data)
        for name, text in sources.items():
            (work / f"{name}.PAS").write_bytes(text.replace("\n", "\r\n").encode("latin1"))
        environment |= {"TPC_DIR": str(work), "EMU2_DEFAULT_DRIVE": "C", "EMU2_DRIVE_C": str(work)}
        result = subprocess.run([*command, "/M", f"{main}.PAS"], cwd=work, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=120, env=environment)
        log = (result.stdout + result.stderr).decode("latin1")
        # emu2 writes lower-case names.
        built = next((path for path in work.iterdir() if path.name.upper() == f"{main}.EXE"), None)
        if built is None and "Error" not in log:
            raise RuntimeError(f"TPC {version} did not run: {log}")
        return built.read_bytes() if built else None, log


def tpc_command(compiler, number):
    """Select the static runner of this compiler image, else emu2."""
    if not (compiler / "TPC.EXE").exists():
        raise FileNotFoundError(f"no TPC.EXE in {compiler}")
    environment = {name: value for name, value in os.environ.items() if not name.startswith("EMU2_")}
    runner = Path(os.environ.get("TPDECOMP_STATIC_DIR") or "/nonexistent").resolve() / number / "tpc"
    record = runner.with_suffix(".sha256")
    if record.exists() and record.read_text().strip() == file_sha(compiler / "TPC.EXE"):
        return [str(runner)], environment
    emulator = emu.emu2_cmd()
    if emulator is None:
        raise FileNotFoundError("neither a static TPC runner nor emu2 is available")
    return [*emulator, "TPC.EXE"], environment


def line_counts(text):
    """Count Pascal and assembly lines as the CLI does, with `inline` as assembly."""
    pascal, asm = cli.code_ratio(text)
    code = direction.COMMENT.sub(lambda m: m[0] if m[0][0] == "'" else "\n" * m[0].count("\n"), text)
    inline = sum(len([line for line in found[0].splitlines() if line.strip()])
                 for found in re.finditer(r"(?i)\binline\s*\([^)]*\)", code))
    return [pascal - inline, asm + inline]


def project_tp5(name, work):
    """Decompile a 5.0 or 5.5 program and compile the project as emitted."""
    work.mkdir(parents=True)
    stem = Path(name).stem
    result = subprocess.run([live_cli.RUST, str(CORPUS / name), "--no", "-p", str(work)], cwd=ROOT,
                            capture_output=True, timeout=600, env={**os.environ, "TPDECOMP_JOBS": "1"})
    (work / "CLI.LOG").write_bytes(result.stdout + result.stderr)
    sources = {path.stem.upper(): path.read_text("latin1") for path in sorted(work.iterdir())
               if path.suffix.upper() == ".PAS" and not path.name.startswith("_")}
    state = {"status": result.returncode, "main": None, "units": [0, 0], "dropped": 0,
             "compiles": False, "exact": False}
    if stem not in sources:
        return state
    counts = {unit: line_counts(text) for unit, text in sources.items()}
    state["main"] = counts.pop(stem)
    state["units"] = [sum(column) for column in zip([0, 0], *counts.values())]
    state["dropped"] = sum(text.count("NOT encodable in inline()") for text in sources.values())
    binaries = {path.name.upper(): path.read_bytes() for path in work.iterdir()
                if path.suffix.upper() in (".OBJ", ".TPU") and not path.name.startswith("_")}
    built, log = compile_tp5(Path(name).parent.name, sources, stem, binaries)
    (work / "TPC.LOG").write_text(log, "latin1")
    state["compiles"] = built is not None
    state["exact"] = built == (CORPUS / name).read_bytes()
    return state


def sweep_tp5(work, names=None):
    names = names or inputs_tp5()
    with ThreadPoolExecutor(jobs(4)) as pool:
        return dict(zip(names, pool.map(lambda name: project_tp5(name, work / name), names)))


def rank_tp5(state):
    """Order the states of one program: a larger tuple is better.

    A project with dropped calls may compile, but it is not the program.
    """
    asm = state["main"][1] + state["units"][1] if state["main"] else 0
    return (state["main"] is not None, state["status"] == 0, state["exact"], state["compiles"],
            -state["dropped"], -asm)


def changes_tp5(expected, actual):
    """Report every change. An equal rank means that only the Pascal lines moved."""
    lines = []
    for name in sorted(expected.keys() | actual.keys()):
        old, new = expected.get(name), actual.get(name)
        if old == new:
            continue
        ranks = [rank_tp5(state) if state else None for state in (old, new)]
        verdict = "new" if old is None else "gone" if new is None else "WORSE" if ranks[1] < ranks[0] \
            else "better" if ranks[1] > ranks[0] else "changed"
        lines.append(f"{name}: {verdict}: {old} -> {new}")
    return lines


def write_rows(path, states):
    rows = ",\n".join(f" {json.dumps(name)}: {json.dumps(state)}" for name, state in states.items())
    path.write_text("{\n" + rows + "\n}\n")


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
            write_rows(LINK_BASELINE, actual)
            return 0
        expected = json.loads(LINK_BASELINE.read_text())
        lines = link_changes({name: state for name, state in expected.items() if not names or name in names}, actual)
        print("\n".join(lines) or "no changes")
        return int(bool(lines))
    if sys.argv[1:2] == ["--tp5"]:
        names = sys.argv[2:]
        update = names == ["--update"]
        actual = sweep_tp5(work.resolve(), None if update else names)
        if update:
            write_rows(TP5_BASELINE, actual)
            return 0
        expected = json.loads(TP5_BASELINE.read_text())
        lines = changes_tp5({name: state for name, state in expected.items() if not names or name in names}, actual)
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
