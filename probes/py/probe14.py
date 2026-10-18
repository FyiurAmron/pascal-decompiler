"""Probe TP 7.0 round 14: does the Error 124 budget reset per PROCEDURE?

probe13: separate asm statements in ONE begin..end. share the budget
(failure at cumulative 1986 lines / 29790 bytes = P30K's point).
So the budget is per compound statement. This round:

  PR2 = two procedures, each one asm statement of 19995 distinctive
        (0AAh) bytes, main block trivial -> OK if per-procedure budget;
        the 0AAh run also verifies unused procedures are still emitted.
  PR3 = ONE procedure with two asm statements of 19995 bytes each
        -> FAIL if statements inside a procedure share the budget.
  PR4 = one procedure with a single 40000-byte asm statement
        -> FAIL if the budget is just the statement size.

Metric: bytes + 1.5*lines + 1.5*label_defs + 2*forward_refs, T = 32760.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402


def packed(fill: str, total_bytes: int) -> str:
    per_line = 15
    n = total_bytes // per_line
    return "\n".join("    db " + ", ".join([fill] * per_line) for _ in range(n))


def wrap_proc(key: str, asm_bodies: list) -> str:
    procs = []
    for idx, body in enumerate(asm_bodies):
        procs.append(f"procedure _Q{idx};\nbegin\n  asm\n{body}\n  end;\nend;")
    main = "  asm\n  nop\n  end;"
    return f"program {key};\n" + "\n".join(procs) + f"\nbegin\n{main}\nend.\n"


SRCS = {
    "PR2": wrap_proc("PR2", [packed("0AAh", 19995), packed("0AAh", 19995)]),
    "PR3": wrap_proc("PR3", [packed("0AAh", 19995), packed("0BBh", 19995)]).replace(
        "procedure _Q1;", "// merged below"),
    "PR4": wrap_proc("PR4", [packed("0AAh", 40000)]),
}

# PR3 needs one procedure holding two statements: build it directly.
SRCS["PR3"] = (
    "program PR3;\n"
    "procedure _Q0;\nbegin\n  asm\n"
    + packed("0AAh", 19995)
    + "\n  end;\n  asm\n"
    + packed("0BBh", 19995)
    + "\n  end;\nend;\n"
    "begin\n  asm\n  nop\n  end;\nend.\n"
)


def main():
    out = dosbox.compile_all("7.0", SRCS, timeout=900)
    for key in SRCS:
        if f"{key}.EXE" in out:
            exe = out.get(f"{key}.EXE", b"")
            aa = b"\xaa" * 5000 in exe
            bb = b"\xbb" * 5000 in exe
            print(f"OK   {key}  aa_run={aa} bb_run={bb} size={len(exe)}")
        else:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l.strip() for l in log.splitlines() if "Error" in l]
            print(f"FAIL {key}  {err[:2]}")


if __name__ == "__main__":
    main()
