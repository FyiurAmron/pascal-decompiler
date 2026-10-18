"""Classify the bundled toolchain as 7.0/7.01 via the documented
7.01 LongInt-shift fix (shifts by more than 16 on 386+ CPUs).

Compiles and RUNS a shift probe under DOSBox-X, then compares the
printed decimals against Python-computed 32-bit wraparound values.
Scratch dir lives under build/tmp; the DOSBox session is timeout-bounded.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402

WORK = Path(__file__).resolve().parents[2] / "build" / "tmp" / "shiftwork"
SRC = """program SHIFT;
var L, R: LongInt;
begin
  L := $12345678; R := L shl 17; WriteLn(R);
  R := L shr 17; WriteLn(R);
  R := L shl 16; WriteLn(R);
  R := L shl 1; WriteLn(R);
  L := -1; R := L shl 17; WriteLn(R);
end.
"""

CASES = [
    (0x12345678, "shl", 17),
    (0x12345678, "shr", 17),
    (0x12345678, "shl", 16),
    (0x12345678, "shl", 1),
    (0xFFFFFFFF, "shl", 17),
]


def expected(value, op, count):
    if op == "shl":
        result = (value << count) & 0xFFFFFFFF
    else:
        result = (value & 0xFFFFFFFF) >> count
    if result >= 0x80000000:
        result -= 0x100000000
    return result


def main():
    tp = dosbox.compiler_dir("7.0")
    cmd = dosbox.dosbox_cmd()
    if tp is None or cmd is None:
        print("toolchain/DOSBox unavailable")
        return 2
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    for f in tp.iterdir():
        if f.is_file():
            shutil.copy(f, WORK / f.name)
    (WORK / "SHIFT.PAS").write_bytes(SRC.replace("\n", "\r\n").encode("latin1"))
    conf = ("[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\n"
            f"mount c {WORK}\nc:\ntpc SHIFT.PAS > SHIFT.LOG\nSHIFT.EXE > SHIFT.OUT\nexit\n")
    (WORK / "run.conf").write_text(conf)
    env = dict(os.environ, SDL_VIDEODRIVER="dummy")
    subprocess.run(cmd + ["-conf", str(WORK / "run.conf"), "-nogui", "-silent", "-exit"],
                   env=env, timeout=180,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    log = WORK / "SHIFT.LOG"
    if not (WORK / "SHIFT.EXE").exists():
        print("COMPILE FAILED")
        print(log.read_text(errors="replace")[-500:] if log.exists() else "(no log)")
        return 1
    lines = (WORK / "SHIFT.OUT").read_text().split()
    ok = True
    for (value, op, count), got in zip(CASES, lines):
        want = expected(value, op, count)
        mark = "OK " if int(got) == want else "BAD"
        if int(got) != want:
            ok = False
        print(f"{mark} {value:#010x} {op} {count}: got {got}, want {want}")
    print("VERDICT:", "FIXED (7.01 behavior)" if ok and len(lines) == len(CASES)
          else "UNFIXED (7.0 behavior)" if len(lines) == len(CASES) else "INCONCLUSIVE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
