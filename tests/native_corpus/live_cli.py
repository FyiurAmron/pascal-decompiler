#!/usr/bin/env python3
"""Compare corpus CLI artifacts from pure Python and the standalone binary.

Run from the repository root. Select modes with --mode, e.g. --mode main
--mode project. The project and TPU runs require the compiler and emulator.
Keep each run's files and diagnostics in a new directory under build/tmp.
Compare files, detection streams, counts, ledger tables, compiler selection
and rebuild verdicts. Do not compare progress messages or execution times.
"""

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
RUST = ROOT / "tpdecomp/target/release/tpdecomp"
MODES = {
    "detect": (".EXE", ".TPU"),
    "main": (".EXE",),
    "unlinked": (".EXE",),
    "project": (".EXE",),
    "plain": (".TPU",),
    "solve": (".TPU",),
}


def run(command, path, mode, directory):
    directory.mkdir(parents=True)
    args = [str(path), "-v", "--no"]
    if mode == "detect":
        args += ["--detect"]
    elif mode == "main":
        args += ["--only-main", "-o", str(directory / "main.PAS")]
    else:
        args += ["-p", str(directory)]
        if mode == "unlinked":
            args += ["--no-ledger"]
        if mode == "plain":
            args += ["--no-solve"]
    result = subprocess.run([*command, *args], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=600,
                            env=dict(os.environ, TPDECOMP_RUST="0", NO_COLOR="1"))
    directory.with_suffix(".log").write_bytes(result.stderr)
    directory.with_suffix(".out").write_bytes(result.stdout)
    directory.with_suffix(".status").write_text(f"{result.returncode}\n")


def ledger(table, errors):
    """Keep measured link rows separate from source metrics and audit rows."""
    measured = {}
    for line in table.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 9 or fields[5] != b"/":
            errors.append(f"malformed ledger row: {line!r}")
            continue
        name, original, linked, paragraph, diffs = (
            fields[0], fields[4], fields[6], fields[7], fields[8])
        if b"-" in (original, linked):
            continue
        if (len(fields) < 12 or fields[10] != b"/" or not diffs.isdigit()
                or not fields[9].isdigit() or not fields[11].isdigit()):
            errors.append(f"missing comparison: {name!r}")
            continue
        if name in measured:
            errors.append(f"duplicate ledger row: {name!r}")
        measured[name] = (original, linked, paragraph, diffs, fields[9], fields[11])
        if original != linked or diffs != b"0" or fields[9] != fields[11]:
            errors.append(f"link discrepancy: {name!r}")
    if not any(row[2] == b"0000" for row in measured.values()):
        errors.append("missing main comparison")
    return measured


def snapshot(path, mode, directory):
    files = {f.name: f.read_bytes() for f in directory.iterdir()}
    status = int(directory.with_suffix(".status").read_text())
    errors = [f"exit {status}"] if status else []
    stdout = directory.with_suffix(".out").read_bytes()
    log = directory.with_suffix(".log").read_bytes()
    if mode == "detect":
        if not stdout:
            errors.append("missing detection")
        files.update(stdout=stdout, stderr=log)
        return files, errors
    if stdout:
        errors.append("unexpected stdout")
    if not any(name.endswith(".PAS") for name in files):
        errors.append("missing source")
    if mode in ("main", "plain", "solve"):
        counts = re.search(rb"\d+ pascal, \d+ asm \([\d.]+% pas\)", log)
        if not counts:
            errors.append("missing line counts")
        else:
            files["<counts>"] = counts[0]
    if mode in ("project", "unlinked"):
        table = re.search(rb"^  file +pas +asm +%pas .*$", log, re.M)
        if not table:
            errors.append("missing table")
        else:
            files["<table>"] = log[table.start():].split(b"Decompiled byte-perfect.")[0]
            if mode == "project":
                files["<ledger>"] = ledger(files["<table>"], errors)
    if mode == "project":
        link = re.search(rb"ledger \(linked with ([^)]+)\)", log)
        if not link:
            errors.append("missing link")
        else:
            files["<compiler>"] = link[1]
    record = files.get("byte-perfect.txt")
    exact = b"Decompiled byte-perfect." in log
    if mode in ("plain", "solve"):
        compiler = re.search(rb"verify: [^\n]*\(TPC ([^)]+)\)", log)
        if not compiler:
            errors.append("missing TPU compiler")
        else:
            files["<compiler>"] = compiler[1]
        mismatch = re.search(rb"rebuilt TPU differs in \d+ bytes?", log)
        compile_only = b"compile-checked as Systex, no byte-compare" in log
        if int(compile_only) + int(bool(mismatch)) + int(exact) > 1:
            errors.append("conflicting TPU verdicts")
        if compile_only:
            files["<verification>"] = b"compile only"
        elif mismatch:
            files["<verification>"] = mismatch[0]
        elif exact:
            files["<verification>"] = b"exact"
        else:
            errors.append("missing or failed TPU verification")
    if mode == "project" or record is not None or exact:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        expected = "".join(f"SHA256 {path.suffix[1:]} {key}: {digest}\n"
                           for key in ("source", "decomp"))
        if record != expected.encode("ascii") or not exact:
            errors.append("missing or invalid exact rebuild")
    return files, errors


def compare(path, mode, work):
    outputs = []
    problems = []
    for label, command in (("py", [sys.executable, "de.py"]), ("rs", [RUST])):
        directory = work / mode / path.relative_to("corpus") / label
        run(command, path, mode, directory)
        files, errors = snapshot(path, mode, directory)
        outputs.append(files)
        problems.extend(f"{label}: {error}" for error in errors)
    py, rs = outputs
    for name in sorted(py.keys() | rs.keys()):
        if name not in py:
            problems.append(f"Rust only: {name}")
        elif name not in rs:
            problems.append(f"Python only: {name}")
        elif py[name] != rs[name]:
            problems.append(f"different: {name}")
    print(mode, path, "; ".join(problems) or "ok", flush=True)
    return not problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", action="append", choices=MODES)
    parser.add_argument("inputs", nargs="*", type=Path)
    args = parser.parse_args()
    os.chdir(ROOT)
    corpus = Path("corpus").resolve()
    paths = sorted({path.resolve() for path in args.inputs or corpus.rglob("*")})
    if any(not path.is_relative_to(corpus) for path in paths):
        parser.error("inputs must be under corpus/")
    paths = [path.relative_to(ROOT) for path in paths]
    cases = [(path, mode) for mode in dict.fromkeys(args.mode or MODES) for path in paths
             if path.is_file() and path.suffix in MODES[mode]]
    if not cases or (args.inputs and set(paths) - {path for path, _ in cases}):
        parser.error("select matching corpus/ inputs and modes")
    subprocess.run(["cargo", "build", "--release", "--offline",
                    "--no-default-features", "--bin", "tpdecomp"], check=True)
    Path("build/tmp").mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(dir="build/tmp", prefix="cli-parity-"))
    print(work, flush=True)
    passed = sum(compare(path, mode, work) for path, mode in cases)
    print(f"{passed}/{len(cases)} exact CLI comparisons")
    return int(passed != len(cases))


if __name__ == "__main__":
    sys.exit(main())
