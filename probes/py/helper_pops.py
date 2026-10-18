import sys
sys.path.insert(0, ".")
from tpdecomp.helpers import shape_offsets, HelperShape
import inspect
src = inspect.getsource(sys.modules["tpdecomp.helpers"])
import re
# find HelperShape constructions with pops
for m in re.finditer(r"HelperShape\(name='([^']+)', pops=(\d+)[^)]*\)", src):
    print(m.group(1), m.group(2))
