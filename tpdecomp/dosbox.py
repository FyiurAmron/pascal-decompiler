"""Compile PAS sources with a real Turbo Pascal compiler running in headless DOSBox-X."""
from __future__ import annotations

import datetime
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Optional

ROOT = Path(__file__).resolve().parent.parent

__all__ = ["ROOT", "compile_all", "compile_make", "compiler_dir",
           "compiler_units_dir", "dosbox_cmd"]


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


def compile_all(version: str, sources: Dict[str, str], timeout: int = 180,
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
    cmd = dosbox_cmd()
    if tp is None or cmd is None:
        raise FileNotFoundError("DOSBox-X or the Turbo Pascal compiler is not available")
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
        conf = "[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\n" \
               f"mount c {work}\nc:\n" + "\n".join(lines) + "\nexit\n"
        (work / "run.conf").write_text(conf)
        env = dict(os.environ, SDL_VIDEODRIVER="dummy")
        subprocess.run(cmd + ["-conf", str(work / "run.conf"), "-nogui", "-silent", "-exit"],
                       env=env, timeout=timeout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        out: Dict[str, bytes] = {}
        for name in sources:
            produced = False
            for ext in (".EXE", ".TPU", ".MAP"):
                # DOS uppercases outputs on the case-sensitive host
                # filesystem, so a mixed-case source name never
                # matches its own products without this fallback.
                for cand in (f"{name}{ext}", f"{name.upper()}{ext}"):
                    p = work / cand
                    if p.exists():
                        out[f"{name}{ext}"] = p.read_bytes()
                        produced = True
                        break
            log = work / f"{name}.LOG"
            if not log.exists():
                log = work / f"{name.upper()}.LOG"
            if not produced and log.exists():
                out[f"{name}.LOG"] = log.read_bytes()
        return out


def compile_make(version: str, sources: Dict[str, str], main: str,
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
    cmd = dosbox_cmd()
    if tp is None or cmd is None:
        raise FileNotFoundError("DOSBox-X or the Turbo Pascal compiler is not available")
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
        conf = "[sdl]\noutput=surface\n[cpu]\ncycles=max\n[autoexec]\n" \
               f"mount c {work}\nc:\ntpc /M{flag} {main}.PAS > {main}.LOG\nexit\n"
        (work / "run.conf").write_text(conf)
        env = dict(os.environ, SDL_VIDEODRIVER="dummy")
        subprocess.run(cmd + ["-conf", str(work / "run.conf"), "-nogui", "-silent", "-exit"],
                       env=env, timeout=timeout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        out: Dict[str, bytes] = {}
        for name in sources:
            for ext in (".TPU",):
                for cand in (f"{name}{ext}", f"{name.upper()}{ext}"):
                    p = work / cand
                    if p.exists():
                        out[f"{name}{ext}"] = p.read_bytes()
                        break
        for ext in (".EXE", ".MAP"):
            for cand in (f"{main}{ext}", f"{main.upper()}{ext}"):
                p = work / cand
                if p.exists():
                    out[f"{main}{ext}"] = p.read_bytes()
                    break
        if not any(name.endswith(".EXE") for name in out):
            for p in work.iterdir():
                if p.suffix.upper() == ".LOG":
                    out[p.name] = p.read_bytes()
        return out
