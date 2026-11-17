"""Benchmark: DIGIWARR reconstruct_bundle wall time plus bundle hash.

The hash gates behavior: any port or optimization must keep it
identical. Run from the repo root, repeat for medians:

    .venv/bin/python bench/digi_reconstruct.py [--repeat N]
"""
import hashlib
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, ".")
sys.path.insert(0, "tests")
from helpers import game_data
from tpdecomp.project import reconstruct_bundle


def once():
    data = game_data("DIGIWARR.EXE")
    t0 = time.perf_counter()
    bundle = reconstruct_bundle(data, "DIGIWARR.EXE")
    wall = time.perf_counter() - t0
    digest = hashlib.sha256()
    for key in sorted(bundle):
        value = bundle[key]
        digest.update(key.encode())
        digest.update(value if isinstance(value, bytes)
                      else value.encode())
    return wall, digest.hexdigest()[:16]


if __name__ == "__main__":
    repeat = int(sys.argv[sys.argv.index("--repeat") + 1]) \
        if "--repeat" in sys.argv else 1
    walls = []
    sha = None
    for _ in range(repeat):
        wall, sha = once()
        walls.append(wall)
    print("reconstruct_bundle wall: %.1fs (median of %d)  sha=%s" % (
        statistics.median(walls), repeat, sha))
