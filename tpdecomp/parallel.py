"""Worker-pool plumbing for independent conversion jobs.

Jobs are pure functions of picklable inputs; results merge
in submission order at the caller, so scheduling never
affects output. TPDECOMP_JOBS pins the worker count
(1 = in-process serial, the debugging path). Where the
environment refuses worker processes, the serial pass
computes the identical result.
"""
from __future__ import annotations

import os
from typing import Callable, Iterable, List, Optional, Tuple


def jobs_count() -> int:
    raw = os.environ.get("TPDECOMP_JOBS", "")
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            pass
    return os.cpu_count() or 1


def run_jobs(fn: Callable, jobs: List,
             initializer: Optional[Callable] = None,
             initargs: Tuple = ()) -> list:
    """Map `fn` over `jobs`, pooled when worthwhile.

    Returns results in job order. Fewer than two jobs (or a
    serial pin) run in-process through the same function.
    """
    count = jobs_count()
    if count <= 1 or len(jobs) < 2:
        return [fn(job) for job in jobs]
    from concurrent.futures import ProcessPoolExecutor
    from multiprocessing import get_context
    try:
        with ProcessPoolExecutor(
                max_workers=min(count, len(jobs)),
                mp_context=get_context("fork"),
                initializer=initializer,
                initargs=initargs) as pool:
            return list(pool.map(fn, jobs))
    except OSError:
        return [fn(job) for job in jobs]
