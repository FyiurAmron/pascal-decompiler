#!/usr/bin/env python3
"""Compare corpus CLI artifacts from pure Python and the standalone binary.

Run from the repository root. Select modes with --mode, e.g. --mode main
--mode project. The project and TPU runs require the compiler and emulator.
Keep each run's files and diagnostics in a new directory under build/tmp.
Compare files, detection streams, counts, ledger tables, compiler selection
and rebuild verdicts. Do not compare progress messages or execution times.

Report two results. An exact comparison requires identical artifacts. The
directional comparison requires that Rust is never worse (direction.py) and
decides the exit status. Use --reuse DIR to assess saved captures again.
"""

import argparse
from collections import Counter, defaultdict
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import direction


ROOT = Path(__file__).resolve().parents[2]
RUST = ROOT / "build/target/release/tpdecomp"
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
                ledger_errors = []
                measured = ledger(files["<table>"], ledger_errors)
                if ledger_errors:
                    errors.extend(ledger_errors)
                else:
                    files["<ledger>"] = measured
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
        else:
            files["<exact>"] = True
    return files, errors


def system_companions(sides):
    """Units that only link or document System, plus the low-data provider."""
    names = {"TPDLOW"}
    for files in sides:
        for name, data in files.items():
            if name.endswith(".PAS") and b"stock code match: System (" in data:
                names.add(name[:-4])
    # A link stub declares one external System entry and nothing else.
    for files in sides:
        for name, data in files.items():
            stub = re.fullmatch(rb"unit (_TPDSYS);\s+interface\s+procedure (TPDR([0-9A-F]{4}));\s+"
                                rb"\{\$L \1\.OBJ\}\s+implementation\s+procedure \2; external;\s+end\.\s*",
                                data) if name.endswith(".PAS") else None
            if stub and names & {f"{prefix}TPD{stub[3].decode()}" for prefix in ("", "_")}:
                names.add(stub[1].decode())
    return names


def assess(py, rs, errors):
    """Classify every artifact difference. Unknown differences are worse."""
    if errors["rs"]:
        return [], [f"rs: {error}" for error in errors["rs"]]
    if errors["py"]:
        # Without a reference only a validated exact rebuild is conclusive.
        if rs.get("<exact>"):
            return ["better: rebuilt without a reference"], []
        return [], ["no usable reference"]
    companions = system_companions((py, rs))
    notes, worse, changed = [], [], {}
    for name in sorted(py.keys() & rs.keys()):
        if name.endswith(".PAS") and py[name] != rs[name]:
            changed[name], lost = direction.compare(
                py[name].decode("latin1"), rs[name].decode("latin1"), companions)
            notes += [f"{name}: {note}" for note in sorted(changed[name])]
            worse += [f"{name}: {item}" for item in lost]
    for name in sorted(py.keys() | rs.keys()):
        if name.endswith(".PAS") and name in changed or py.get(name) == rs.get(name):
            continue
        stem = name.rsplit(".", 1)[0]
        if stem in companions or name == "SYSTEM.TPU" and name not in py:
            notes.append(f"{name}: policy: System companion")
        elif name.endswith(".OBJ") and name in py and name in rs and any(
                note.startswith("policy: System") for note in changed.get(stem + ".PAS", ())):
            notes.append(f"{name}: policy: System companion reference")
        elif name in ("<table>", "<counts>") and name in py and name in rs:
            # Derived from the sources and rows compared above.
            notes.append(f"{name}: derived")
        elif name == "<ledger>" and name in py and name in rs:
            # snapshot() already requires zero differences in each row.
            rows = [{key: value for key, value in side[name].items()
                     if key.decode().rsplit(".", 1)[0] not in companions | {"System", "SYSTEM"}}
                    for side in (py, rs)]
            if rows[0] != rows[1]:
                worse.append("<ledger>: measured rows differ")
        elif name != "<exact>" or name in py:
            worse.append(f"{name}: unexplained difference")
    return notes, worse


def compare(path, mode, work, totals, commands):
    outputs = []
    problems = []
    failures = {}
    for label, command in commands:
        directory = work / mode / path.relative_to("corpus") / label
        if command:
            run(command, path, mode, directory)
        files, errors = snapshot(path, mode, directory)
        outputs.append(files)
        failures[label] = errors
        problems.extend(f"{label}: {error}" for error in errors)
    py, rs = outputs
    notes, worse = assess(py, rs, failures)
    # Count validated records independently of source and ledger matches.
    for label, files in zip(("py", "rs"), outputs):
        totals[label] += int(files.pop("<exact>", False))
    totals["cases"] += 1
    for key in ("<compiler>", "<ledger>"):
        totals[key] += key in py and py[key] == rs.get(key)
    for name in sorted(py.keys() | rs.keys()):
        if name not in py:
            problems.append(f"Rust only: {name}")
        elif name not in rs:
            problems.append(f"Python only: {name}")
        elif py[name] != rs[name]:
            problems.append(f"different: {name}")
    print(mode, path, "; ".join(problems) or "ok", flush=True)
    for note in notes:
        print("  ", note)
    for item in worse:
        print("   WORSE", item)
    totals["matches"] += not problems
    totals["parity"] += not worse


def report(mode, totals):
    cases = totals["cases"]
    parts = [f"{mode}: {totals['matches']}/{cases} exact CLI comparisons",
             f"not worse: {totals['parity']}/{cases}"]
    if mode in ("project", "plain", "solve"):
        parts.append(f"same compiler: {totals['<compiler>']}/{cases}")
        parts.append(f"exact rebuilds: Python {totals['py']}/{cases}, "
                     f"Rust {totals['rs']}/{cases}")
    if mode == "project":
        parts.append(f"same measured ledger: {totals['<ledger>']}/{cases}")
    print("; ".join(parts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", action="append", choices=MODES)
    parser.add_argument("inputs", nargs="*", type=Path)
    parser.add_argument("--reuse", type=Path, metavar="DIR",
                        help="assess an earlier capture without running either CLI")
    args = parser.parse_args()
    os.chdir(ROOT)
    corpus = Path("corpus").resolve()
    # synthetic.py compares the generated programs without a compiler.
    default = (path for path in corpus.rglob("*") if corpus / "synthetic" not in path.parents)
    paths = sorted({path.resolve() for path in args.inputs or default})
    if any(not path.is_relative_to(corpus) for path in paths):
        parser.error("inputs must be under corpus/")
    paths = [path.relative_to(ROOT) for path in paths]
    cases = [(path, mode) for mode in dict.fromkeys(args.mode or MODES) for path in paths
             if path.is_file() and path.suffix in MODES[mode]]
    if not cases or (args.inputs and set(paths) - {path for path, _ in cases}):
        parser.error("select matching corpus/ inputs and modes")
    commands = (("py", [sys.executable, "de.py"]), ("rs", [RUST]))
    if args.reuse:
        work = args.reuse
        commands = (("py", None), ("rs", None))
        cases = [(path, mode) for path, mode in cases
                 if (work / mode / path.relative_to("corpus") / "py").is_dir()]
        if not cases:
            parser.error("no matching captures")
    else:
        work = capture_directory()
    print(work, flush=True)
    totals = defaultdict(Counter)
    for path, mode in cases:
        compare(path, mode, work, totals[mode], commands)
    for mode, counts in totals.items():
        report(mode, counts)
    passed = sum(counts["matches"] for counts in totals.values())
    parity = sum(counts["parity"] for counts in totals.values())
    print(f"{passed}/{len(cases)} exact CLI comparisons")
    print(f"{parity}/{len(cases)} not worse than Python")
    return int(parity != len(cases))


def capture_directory():
    subprocess.run(["cargo", "build", "--release", "--offline",
                    "--no-default-features", "--bin", "tpdecomp"], check=True)
    Path("build/tmp").mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(dir="build/tmp", prefix="cli-parity-"))
    return work


if __name__ == "__main__":
    sys.exit(main())
