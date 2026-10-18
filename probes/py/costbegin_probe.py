"""Calibrate TPC 7.01 cost of bare compound statements, flake-guarded.

Retry: a single FAIL is retried once (a transient DOSBox hiccup
must not poison a threshold). Every boundary claim prints the
TPC error text so a non-124 failure is visible as such.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/costbegin_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox


def prog(n):
    lines = ["program CBEG;", "begin"]
    lines += ["  begin", "  end;"] * n
    lines += ["end."]
    return "\n".join(lines) + "\n"


results = {}


def compiles(n):
    if n in results:
        return results[n][0]
    out = dosbox.compile_all("7.01", {"CBEG": prog(n)}, timeout=600)
    ok = "CBEG.EXE" in out
    err = ""
    if not ok:
        if "CBEG.LOG" in out:
            err = [ln.strip() for ln in
                   out["CBEG.LOG"].decode("latin1", "replace").splitlines()
                   if "rror" in ln][:2]
        else:
            err = ["NO-LOG"]
    else:
        # A missing EXE with no log is a harness flake, not a result.
        pass
    if not ok:
        out2 = dosbox.compile_all("7.01", {"CBEG": prog(n)}, timeout=600)
        ok2 = "CBEG.EXE" in out2
        print(f"  n={n}: FAIL {err} retry={'OK' if ok2 else 'FAIL'}", flush=True)
        ok = ok2
    else:
        print(f"  n={n}: OK", flush=True)
    results[n] = (ok, err)
    return ok


grid = [500, 1500, 3000, 6000]
lo, hi = 1, None
prev = None
for n in grid:
    ok = compiles(n)
    if ok:
        best = n
    else:
        hi, lo = n, prev or 1
        break
    prev = n
else:
    print("all compile; no bound")
    raise SystemExit(0)
while lo + 1 < hi:
    mid = (lo + hi) // 2
    if compiles(mid):
        lo = mid
    else:
        hi = mid
print(f"COSTBEGIN RESULT max: {lo}, first fail: {hi}", flush=True)
