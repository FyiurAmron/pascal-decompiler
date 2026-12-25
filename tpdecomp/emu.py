"""Compile PAS sources with a real Turbo Pascal compiler running headless.

Three DOS backends: emu2 (one short process per compiler run, see
`tools/fetch_emu2.sh`), then DOSBox-X, then DOSEMU2 (JIT, no KVM needed).
`TPDECOMP_EMU=emu2|dosbox|dosemu` forces one.
"""
from __future__ import annotations

import datetime
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional

from ._accel import _enabled, _rust

ROOT = Path(__file__).resolve().parent.parent

__all__ = ["ROOT", "compile_all", "compile_make", "compiler_dir",
           "compiler_units_dir", "dosbox_cmd", "dosemu_cmd", "emu2_cmd"]


def compiler_dir(version: str) -> Optional[Path]:
    if version == "7.0":
        env = os.environ.get("TP70_DIR")
        cand = Path(env) if env else ROOT / "tools" / "tp70"
    elif version == "7.01":
        env = os.environ.get("TP701_DIR")
        cand = Path(env) if env else ROOT / "tools" / "tp701"
    elif version == "5.5":
        env = os.environ.get("TP55_DIR")
        cand = Path(env) if env else ROOT / "tools" / "tp55"
    else:
        return None
    return cand if (cand / "TPC.EXE").exists() else None


def compiler_units_dir(version: str) -> Optional[Path]:
    """Installed unit TPUs beside the compiler, if the split units exist."""
    compiler = compiler_dir(version)
    if compiler is None:
        return None
    candidates = (compiler / "units", compiler / "UNITS", compiler.parent / "UNITS")
    return next((path for path in candidates if path.is_dir()), None)


def dosbox_cmd() -> Optional[list]:
    exe = shutil.which("dosbox-x")
    if not exe:
        return None
    if not os.environ.get("DISPLAY") and shutil.which("xvfb-run"):
        return ["xvfb-run", "-a", exe]
    return [exe]


def dosemu_cmd() -> Optional[list]:
    exe = shutil.which("dosemu")
    return [exe] if exe else None


def emu2_cmd() -> Optional[list]:
    """The emu2 command: `EMU2_DIR`, else `tools/emu2`, else PATH."""
    env = os.environ.get("EMU2_DIR")
    exe = shutil.which("emu2", path=env or str(ROOT / "tools" / "emu2"))
    if exe is None and not env:
        exe = shutil.which("emu2")
    return [exe] if exe else None


def _emu_flavor() -> str:
    """Backend to use: env override, else the first of emu2, dosbox and dosemu."""
    force = os.environ.get("TPDECOMP_EMU", "").strip().lower()
    if force in ("emu2", "dosemu", "dosbox"):
        return force
    if force:
        raise ValueError("TPDECOMP_EMU must be emu2, dosbox or dosemu, got %r" % force)
    if emu2_cmd() is not None:
        return "emu2"
    if dosbox_cmd() is not None:
        return "dosbox"
    return "dosemu"


def _run_dosbox(work: Path, lines: List[str], timeout: int) -> None:
    conf = "[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\n" \
           f"mount c {work}\nc:\n" + "\n".join(lines) + "\nexit\n"
    (work / "run.conf").write_text(conf)
    env = dict(os.environ, SDL_VIDEODRIVER="dummy")
    cmd = dosbox_cmd()
    assert cmd is not None
    subprocess.run(cmd + ["-conf", str(work / "run.conf"), "-nogui", "-silent", "-exit"],
                   env=env, timeout=timeout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _run_dosemu(work: Path, lines: List[str], timeout: int) -> None:
    (work / "local").mkdir(exist_ok=True)
    (work / "BUILD.BAT").write_bytes(("\r\n".join(lines + ["exitemu"]) + "\r\n").encode("latin1"))
    env = dict(os.environ, TERM="dumb")
    cmd = dosemu_cmd()
    if cmd is None:
        raise FileNotFoundError("dosemu backend selected but dosemu is not installed")
    subprocess.run(cmd + ["-o", str(work / "dosemu.log"),
                          "--Flocal_dir", str(work / "local"),
                          "-t", "-K", str(work), "-E", "BUILD.BAT",
                          "-I", '$_cpu_vm="jit"'],
                   env=env, timeout=timeout, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _run_emu2(work: Path, lines: List[str], timeout: int) -> None:
    """Run each `program arguments > LOG` line in its own process.

    emu2 has no COMMAND.COM. The time limit covers all lines.
    """
    cmd = emu2_cmd()
    if cmd is None:
        raise FileNotFoundError("emu2 backend selected but emu2 is not installed")
    # Drive mappings and code pages of the user do not apply here.
    env = {name: value for name, value in os.environ.items() if not name.startswith("EMU2_")}
    start = time.monotonic()
    for line in lines:
        command, _, log = line.partition(">")
        words = command.split()
        if not words or any(c in line.replace(">", "", 1) for c in "<>|%") or len(log.split()) > 1:
            raise ValueError("emu2 cannot run the batch line %r" % line)
        program = next((p for p in (_find(work, words[0], ext) for ext in ("", ".COM", ".EXE")) if p), None)
        if program is None:
            raise FileNotFoundError("the DOS program is not in the work directory")
        full = cmd + [program.name] + words[1:]
        left = None if timeout is None else max(0.0, timeout - (time.monotonic() - start))
        with open(work / log.strip() if log.strip() else os.devnull, "wb") as out:
            try:
                subprocess.run(full, cwd=work, env=env, timeout=left, stdin=subprocess.DEVNULL,
                               stdout=out, stderr=subprocess.DEVNULL)
            except subprocess.TimeoutExpired:
                raise subprocess.TimeoutExpired(full, timeout) from None


def _run_session(work: Path, lines: List[str], timeout: int) -> None:
    flavor = _emu_flavor()
    if flavor == "emu2":
        _run_emu2(work, lines, timeout)
    elif flavor == "dosemu":
        if dosemu_cmd() is None:
            if os.environ.get("TPDECOMP_EMU", "").strip():
                raise FileNotFoundError("dosemu backend selected but dosemu is not installed")
            raise FileNotFoundError("no DOS emulator available (need emu2, dosbox-x or dosemu)")
        _run_dosemu(work, lines, timeout)
    else:
        if dosbox_cmd() is None:
            raise FileNotFoundError("dosbox backend selected but dosbox-x is not installed")
        _run_dosbox(work, lines, timeout)


def _find(work: Path, name: str, ext: str) -> Optional[Path]:
    # DOSBox-X uppercases outputs on the case-sensitive host
    # filesystem, DOSEMU2 lowercases them, so a mixed-case source
    # name never matches its own products without a
    # case-insensitive scan.
    want = f"{name}{ext}".upper()
    for p in work.iterdir():
        if p.is_file() and p.name.upper() == want:
            return p
    return None


def compile_all(version: str, sources: Dict[str, str], timeout: int = 180,
                objects: Optional[Dict[str, bytes]] = None,
                mtimes: Optional[Dict[str, datetime.datetime]] = None,
                extra_units: Optional[Dict[str, bytes]] = None,
                ) -> Dict[str, bytes]:
    """Routes to Rust unless disabled; see `_compile_all_py`."""
    if not _enabled():
        return compile_all_py(version, sources, timeout, objects,
                              mtimes, extra_units)
    tp = compiler_dir(version)
    if tp is None:
        raise FileNotFoundError("the Turbo Pascal compiler is not available")
    from tpdecomp.toolchain import check_recorded
    for required in ("TPC.EXE", "TURBO.TPL"):
        candidate = tp / required
        if candidate.exists():
            check_recorded(candidate)
    units = compiler_units_dir(version)
    stamps = None
    if mtimes:
        stamps = {name: mtimes[name].timestamp()
                  for name in sources if name in mtimes}
    return dict(_rust.compile_all(
        str(tp), str(units) if units is not None else None,
        dict(sources), timeout,
        objects if objects is None else dict(objects),
        stamps or {}, dict(extra_units or {})))


def compile_all_py(version: str, sources: Dict[str, str], timeout: int = 180,
                   objects: Optional[Dict[str, bytes]] = None,
                   mtimes: Optional[Dict[str, datetime.datetime]] = None,
                   extra_units: Optional[Dict[str, bytes]] = None,
                   ) -> Dict[str, bytes]:
    """Compile every source (name -> PAS text, 8.3 names) in one DOSBox session.

    Returns {OUTPUT_FILE_NAME: bytes} for every .EXE/.TPU/.MAP produced; a missing entry
    means the compiler rejected the source (its `NAME.LOG` is returned under that key).
    An `objects` dict (even an empty one) selects the object-linked mode:
    /GD is passed so the linker MAP file is produced; None leaves the
    plain source-only build.
    `mtimes` pins source-file mtimes (name -> moment) before the
    session runs: TPC stamps each TPU file record from its source
    mtime, so byte-perfect TPU rebuilds touch the recorded moment.
    `extra_units` stages precompiled dependency TPUs (filename ->
    bytes) beside the sources, so a unit verifies against its
    original siblings instead of their reconstructions.
    Recorded toolchain files that mismatch their SHA pin fail loudly.
    """
    tp = compiler_dir(version)
    if tp is None:
        raise FileNotFoundError("the Turbo Pascal compiler is not available")
    from tpdecomp.toolchain import check_recorded
    for required in ("TPC.EXE", "TURBO.TPL"):
        candidate = tp / required
        if candidate.exists():
            check_recorded(candidate)
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        for f in tp.iterdir():
            if f.is_file():
                shutil.copy(f, work / f.name)
        for filename, contents in (objects or {}).items():
            (work / filename).write_bytes(contents)
        for filename, blob in (extra_units or {}).items():
            (work / filename).write_bytes(blob)
        units = compiler_units_dir(version)
        if units:
            for f in units.glob("*.TPU"):
                shutil.copy(f, work / f.name)
        lines = []
        for name, text in sources.items():
            (work / f"{name}.PAS").write_bytes(text.replace("\n", "\r\n").encode("latin1"))
            if mtimes and name in mtimes:
                stamp = mtimes[name].timestamp()
                os.utime(work / f"{name}.PAS", (stamp, stamp))
            lines.append(f"tpc{' /GD' if objects is not None else ''} "
                         f"{name}.PAS > {name}.LOG")
        _run_session(work, lines, timeout)
        out: Dict[str, bytes] = {}
        for name in sources:
            produced = False
            for ext in (".EXE", ".TPU", ".MAP"):
                p = _find(work, name, ext)
                if p is not None:
                    out[f"{name}{ext}"] = p.read_bytes()
                    produced = True
            log = _find(work, name, ".LOG")
            if not produced and log is not None:
                out[f"{name}.LOG"] = log.read_bytes()
        return out


def compile_make(version: str, sources: Dict[str, str], main: str,
                 timeout: int = 180,
                 objects: Optional[Dict[str, bytes]] = None,
                 mtimes: Optional[Dict[str, datetime.datetime]] = None,
                 ) -> Dict[str, bytes]:
    """Routes to Rust unless disabled; see `_compile_make_py`."""
    if not _enabled():
        return compile_make_py(version, sources, main, timeout,
                               objects, mtimes)
    tp = compiler_dir(version)
    if tp is None:
        raise FileNotFoundError("the Turbo Pascal compiler is not available")
    from tpdecomp.toolchain import check_recorded
    for required in ("TPC.EXE", "TURBO.TPL"):
        candidate = tp / required
        if candidate.exists():
            check_recorded(candidate)
    units = compiler_units_dir(version)
    stamps = None
    if mtimes:
        stamps = {name: mtimes[name].timestamp()
                  for name in sources if name in mtimes}
    return dict(_rust.compile_make(
        str(tp), str(units) if units is not None else None,
        dict(sources), main, timeout,
        objects if objects is None else dict(objects), stamps or {}))


def compile_make_py(version: str, sources: Dict[str, str], main: str,
                    timeout: int = 180,
                    objects: Optional[Dict[str, bytes]] = None,
                    mtimes: Optional[Dict[str, datetime.datetime]] = None,
                    ) -> Dict[str, bytes]:
    """Build `main` with `tpc /M`, letting TPC order circular units itself.

    Single-pass `compile_all` cannot build interface/implementation
    cycles (neither member's TPU exists first); make mode compiles
    whatever is missing in dependency order. Returns the same
    {OUTPUT_FILE_NAME: bytes} shape (EXE/TPU/MAP, else NAME.LOG).
    With `objects`, units link /GD so the linker MAP is produced.
    `mtimes` pins source-file mtimes like compile_all (only the
    intermediate TPUs carry stamps; the linked EXE has none).
    """
    tp = compiler_dir(version)
    if tp is None:
        raise FileNotFoundError("the Turbo Pascal compiler is not available")
    from tpdecomp.toolchain import check_recorded
    for required in ("TPC.EXE", "TURBO.TPL"):
        candidate = tp / required
        if candidate.exists():
            check_recorded(candidate)
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        for f in tp.iterdir():
            if f.is_file():
                shutil.copy(f, work / f.name)
        for filename, contents in (objects or {}).items():
            (work / filename).write_bytes(contents)
        units = compiler_units_dir(version)
        if units:
            for f in units.glob("*.TPU"):
                shutil.copy(f, work / f.name)
        for name, text in sources.items():
            (work / f"{name}.PAS").write_bytes(text.replace("\n", "\r\n").encode("latin1"))
            if mtimes and name in mtimes:
                stamp = mtimes[name].timestamp()
                os.utime(work / f"{name}.PAS", (stamp, stamp))
        flag = " /GD" if objects is not None else ""
        _run_session(work, [f"tpc /M{flag} {main}.PAS > {main}.LOG"], timeout)
        out: Dict[str, bytes] = {}
        for name in sources:
            p = _find(work, name, ".TPU")
            if p is not None:
                out[f"{name}.TPU"] = p.read_bytes()
        for ext in (".EXE", ".MAP"):
            p = _find(work, main, ext)
            if p is not None:
                out[f"{main}{ext}"] = p.read_bytes()
        if not any(name.endswith(".EXE") for name in out):
            for p in work.iterdir():
                if p.suffix.upper() == ".LOG":
                    out[p.name] = p.read_bytes()
        return out
