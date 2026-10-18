"""Meta-probe: run the archived probes once, in short batches.

Usage (from the repository root):

    python3 probes/run_py_probes.py                 # one batch, ~3 min
    python3 probes/run_py_probes.py --budget 240
    python3 probes/run_py_probes.py --retry-failed  # rerun recorded failures
    python3 probes/run_py_probes.py --force         # rerun everything
    python3 probes/run_py_probes.py --only probes/py/vsec_probe.py

Each invocation executes probes/py/**/*.py from the repository root
with TMPDIR=build/tmp (the documented Run: convention), skipping
`_`-prefixed meta-probes and every probe that already has a row in
build/tmp/_probe_runs/results.tsv. A batch stops launching new
probes once its budget is spent; the running probe finishes, so
one invocation stays within a few minutes. Repeat it until it
reports nothing left (a full sweep is a series of short bursts,
not one long run).

--only reruns exactly the named probes (paths as recorded in
results.tsv), whatever their last row was; it is the targeted
tool for a known subset, e.g. probes whose input was restored.

Per-probe runs are bounded (default 120 s) and the whole process
group is killed on timeout, so no DOSBox instance outlives its
probe. A probe whose docstring carries a `probe-timeout: N` line
gets that bound instead (capped at 600 s), which keeps probes that
legitimately run several emulator sessions from tripping the
default. One log per probe and the append-only TSV live under
build/tmp/_probe_runs/; runtime output belongs to build/tmp, not
to the archive.
"""
from __future__ import annotations

import argparse
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "build" / "tmp" / "_probe_runs"
RESULTS = RUNS / "results.tsv"


def probe_timeout(path: Path, default: float) -> float:
    """Per-probe bound: `probe-timeout: N` in the docstring, else default.

    The value is capped at 600 s (the project-wide command bound).
    """
    try:
        head = path.read_text(encoding="utf-8", errors="replace")[:4000]
    except OSError:
        return default
    match = re.search(r"probe-timeout:\s*(\d+)", head)
    if not match:
        return default
    return min(600.0, float(match.group(1)))


def load_results() -> dict:
    """probe -> last recorded (rc, seconds)."""
    done = {}
    if RESULTS.is_file():
        for line in RESULTS.read_text().splitlines():
            parts = line.split("\t")
            if len(parts) == 3:
                done[parts[0]] = (int(parts[1]), float(parts[2]))
    return done


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--budget", type=float, default=150.0,
                    help="stop launching new probes after this many "
                         "seconds (default 150)")
    ap.add_argument("--timeout", type=float, default=120.0,
                    help="bound on one probe, seconds (default 120)")
    ap.add_argument("--force", action="store_true",
                    help="run every probe, recorded or not")
    ap.add_argument("--retry-failed", action="store_true",
                    help="run only the probes whose last row failed")
    ap.add_argument("--only", nargs="+", metavar="REL",
                    help="rerun exactly these probes (repository-"
                         "relative paths as recorded in results.tsv)")
    args = ap.parse_args(argv)
    (ROOT / "build" / "tmp").mkdir(parents=True, exist_ok=True)
    RUNS.mkdir(parents=True, exist_ok=True)
    probes = [p for p in sorted((ROOT / "probes" / "py").rglob("*.py"))
              if not any(part.startswith("_")
                         for part in
                         p.relative_to(ROOT / "probes" / "py").parts)]
    recorded = load_results()
    if args.only:
        wanted = set(args.only)
        unknown = sorted(wanted - {str(p.relative_to(ROOT)) for p in probes})
        if unknown:
            ap.error("--only: unknown probe(s): %s" % ", ".join(unknown))
        todo = [p for p in probes if str(p.relative_to(ROOT)) in wanted]
    elif args.force:
        todo = probes
    elif args.retry_failed:
        todo = [p for p in probes
                if recorded.get(str(p.relative_to(ROOT)), (0,))[0] != 0]
    else:
        todo = [p for p in probes if str(p.relative_to(ROOT)) not in recorded]
    if not todo:
        print("nothing left: %d probes recorded" % len(recorded))
        return 0
    env = dict(os.environ)
    env["TMPDIR"] = str(ROOT / "build" / "tmp")
    env["PYTHONPATH"] = ".:tests"
    env["PYTHONUNBUFFERED"] = "1"
    started_batch = time.monotonic()
    ran = 0
    failed = 0
    with RESULTS.open("a") as results:
        for probe in todo:
            if ran and time.monotonic() - started_batch >= args.budget:
                break
            rel = str(probe.relative_to(ROOT))
            log = RUNS / (rel.replace("/", "__") + ".log")
            timeout = probe_timeout(probe, args.timeout)
            started = time.monotonic()
            try:
                proc = subprocess.Popen(
                    [sys.executable, str(probe)], cwd=str(ROOT), env=env,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    start_new_session=True)
                try:
                    out, _ = proc.communicate(timeout=timeout)
                    rc = proc.returncode
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGTERM)
                    try:
                        out, _ = proc.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        os.killpg(proc.pid, signal.SIGKILL)
                        out, _ = proc.communicate()
                    rc = -9
            except Exception as err:  # noqa: BLE001 - record and continue
                out = ("runner error: %r" % (err,)).encode()
                rc = -1
            elapsed = time.monotonic() - started
            log.write_bytes(out[-200000:])
            results.write("%s\t%d\t%.1f\n" % (rel, rc, elapsed))
            results.flush()
            ran += 1
            if rc != 0:
                failed += 1
            print("%-52s rc=%-3d %6.1fs" % (rel, rc, elapsed), flush=True)
    left = len([p for p in probes
                if str(p.relative_to(ROOT)) not in load_results()])
    print("%d run (%d failed), %d left, %.0fs batch"
          % (ran, failed, left, time.monotonic() - started_batch))
    if failed:
        print("rerun failures with --retry-failed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
