"""CTBPPAT auto-y: patch the scratch copy's key reader call, then run it."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
from tpdecomp.dosbox import dosbox_cmd

R = Path("build/tmp/rte200")

# --- patch the scratch copy: push ss; push di; call keyread ---
#  (file 0xAB2A: 16 57 E8 1F D0) -> mov byte [di],'Y'; nop; nop
import _rte200
orig_path = _rte200.ctbppat_orig()
if orig_path is None:
    _rte200.skip("CTBPPAT.EXE")
data = bytearray(orig_path.read_bytes())
assert data[0xAB2A:0xAB2F] == bytes.fromhex("1657e81fd0"), \
    data[0xAB2A:0xAB2F].hex()
data[0xAB2A:0xAB2F] = bytes.fromhex("c605599090")
(R / "CTBPPAT_autoy2.exe").write_bytes(bytes(data))
print("patched copy written (auto-y at file 0xAB2A)")

# --- stage + run with log preservation ---
u_path = R / "ctbppat_U_orig.exe"
if not u_path.is_file():
    # rte200_ctbppat_run.py saves this scratch EXE; build it here
    # when that probe has not run yet.
    from tpdecomp.dosbox import compile_all
    PROG = ("program T;\nuses Crt;\nbegin\n  TextColor(7);\n"
            "  Delay(1);\n  Sound(440);\n  Delay(1);\n"
            "  NoSound;\nend.\n")
    built = compile_all("7.01", {"U": PROG}, timeout=180)
    if "U.EXE" not in built:
        print("scratch U.EXE did not compile")
        raise SystemExit(1)
    u_path.write_bytes(built["U.EXE"])
exe = u_path.read_bytes()
work = Path(tempfile.mkdtemp(prefix="ctbppat"))
try:
    (work / "CTBPPAT.EXE").write_bytes(
        (R / "CTBPPAT_autoy2.exe").read_bytes())
    (work / "U.EXE").write_bytes(exe)
    conf = ("[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\n"
            f"mount c {work}\nc:\nCTBPPAT.EXE U.EXE > OUT.LOG\nexit\n")
    (work / "run.conf").write_text(conf)
    env = dict(os.environ, SDL_VIDEODRIVER="dummy")
    proc = subprocess.Popen(
        dosbox_cmd() + ["-conf", str(work / "run.conf"), "-nogui",
                        "-silent", "-exit"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        proc.communicate(timeout=60)
        print("exit:", proc.returncode)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        print("TIMEOUT (another prompt waits); logs preserved below")
    for name in ("OUT.LOG", "U.EXE", "U.EX$"):
        p = work / name
        if p.exists():
            dest = R / f"ctbppat_auto_{name.replace('.', '_')}.bin"
            shutil.copy(p, dest)
            print(f"saved {name} ({p.stat().st_size}B) -> {dest.name}")
        else:
            print(f"absent: {name}")
    log = work / "OUT.LOG"
    if log.exists():
        print("===== OUT.LOG =====")
        print(log.read_bytes().decode("latin1", "replace")[:2500])
finally:
    shutil.rmtree(work, ignore_errors=True)
print("no emulator left:", proc.poll() is not None)
