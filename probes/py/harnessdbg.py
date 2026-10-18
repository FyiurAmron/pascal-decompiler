import os, shutil, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, "tests")
import dosbox
tp = dosbox.compiler_dir("7.0"); cmd = dosbox.dosbox_cmd()
print("tp:", tp, "cmd:", cmd)
with tempfile.TemporaryDirectory() as td:
    work = Path(td)
    for f in tp.iterdir():
        if f.is_file():
            shutil.copy(f, work / f.name)
    (work / "WGM.PAS").write_bytes(b"program WGm;\nbegin\nend.\n".replace(b"\n", b"\r\n"))
    conf = ("[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\n"
            f"mount c {work}\nc:\ntpc WGM.PAS > WGM.LOG\nexit\n")
    (work / "run.conf").write_text(conf)
    env = dict(os.environ, SDL_VIDEODRIVER="dummy")
    r = subprocess.run(cmd + ["-conf", str(work / "run.conf"), "-nogui", "-silent", "-exit"],
                       env=env, timeout=120, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    print("rc:", r.returncode)
    print("stderr:", r.stderr.decode()[:300])
    print("work contents:", sorted(p.name for p in work.iterdir()))
