"""Shim: the DOS compile harness lives in tpdecomp.emu."""
from tpdecomp.emu import *  # noqa: F401,F403
from tpdecomp.emu import (ROOT, compile_all, compiler_dir,  # noqa: F401
                             compiler_units_dir, dosbox_cmd)
