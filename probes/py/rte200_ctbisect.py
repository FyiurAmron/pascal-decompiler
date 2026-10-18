"""Bisect the CTBPPAT hang: no-args runs of original vs auto-y copy."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
from tpdecomp.dosbox import dosbox_cmd

R = Path("build/tmp/rte200")


def run(name, blob, args, timeout):
    work = Path(tempfile.mkdtemp(prefix="ctbis"))
    try:
        (work / "CTBPPAT.EXE").write_bytes(blob)
        conf = ("[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\n"
                f"mount c {work}\nc:\nCTBPPAT.EXE{args} > OUT.LOG\nexit\n")
        (work / "run.conf").write_text(conf)
        env = dict(os.environ, SDL_VIDEODRIVER="dummy")
        proc = subprocess.Popen(
            dosbox_cmd() + ["-conf", str(work / "run.conf"), "-nogui",
                            "-silent", "-exit"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            proc.communicate(timeout=timeout)
            status = f"exit {proc.returncode}"
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            status = "TIMEOUT"
        log = (work / "OUT.LOG").read_bytes() \
            if (work / "OUT.LOG").exists() else b""
        print(f"{name}: {status}, OUT.LOG {len(log)}B")
        if log:
            print("  >>> " + log.decode("latin1", "replace")[:600])
    finally:
        shutil.rmtree(work, ignore_errors=True)


import _rte200
orig_path = _rte200.ctbppat_orig()
if orig_path is None:
    _rte200.skip("CTBPPAT.EXE")
orig = orig_path.read_bytes()
# The auto-y patch (see rte200_ctbppat_autoy.py): replace the key
# reader call with `mov byte [di],'Y'; nop; nop`.
auto = bytearray(orig)
assert auto[0xAB2A:0xAB2F] == bytes.fromhex("1657e81fd0"), \
    auto[0xAB2A:0xAB2F].hex()
auto[0xAB2A:0xAB2F] = bytes.fromhex("c605599090")
auto = bytes(auto)
run("orig-noargs ", orig, "", 30)
run("autoy-noargs", auto, "", 30)
