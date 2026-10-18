"""Run a DOS program headlessly under DOSBox-X with file staging.

Stages files, executes autoexec commands, returns read-back files.
Every emulator process is bounded and reaped (never left running).
"""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import sys
sys.path.insert(0, ".")
from tpdecomp.dosbox import dosbox_cmd


def run_dos(files: dict, commands: list, timeout: int = 120,
            keep: tuple = ()) -> dict:
    """files: {name: bytes} staged; commands: autoexec lines (no exit).

    Returns {name: bytes} for surviving staged files + `keep` outputs.
    Raises on emulator/timeout failure (process always reaped).
    """
    cmd = dosbox_cmd()
    if cmd is None:
        raise FileNotFoundError("DOSBox-X unavailable")
    work = Path(tempfile.mkdtemp(prefix="dospatch"))
    try:
        for name, blob in files.items():
            (work / name).write_bytes(blob)
        conf = ("[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\n"
                f"mount c {work}\nc:\n" + "\n".join(commands) + "\nexit\n")
        (work / "run.conf").write_text(conf)
        env = dict(os.environ, SDL_VIDEODRIVER="dummy")
        proc = subprocess.Popen(
            cmd + ["-conf", str(work / "run.conf"), "-nogui",
                   "-silent", "-exit"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise TimeoutError(f"DOSBox-X overran {timeout}s; killed")
        if proc.returncode not in (0, None):
            pass  # DOS programs often exit nonzero; outputs decide
        out = {}
        for name in list(files) + list(keep):
            p = work / name
            if p.exists():
                out[name] = p.read_bytes()
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)
