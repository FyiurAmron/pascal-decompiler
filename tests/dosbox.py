"""Shim: the DOSBox compile harness moved to tpdecomp.dosbox."""
from tpdecomp.dosbox import *  # noqa: F401,F403
from tpdecomp.dosbox import (ROOT, compile_all, compiler_dir,  # noqa: F401
                             compiler_units_dir, dosbox_cmd)
