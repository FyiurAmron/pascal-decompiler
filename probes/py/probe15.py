"""Probe TP 7.0 round 15: what makes a procedure's code actually get emitted?

PR2 (probe14): two unreferenced procedures with 19995 0AAh/0BBh bytes each
compiled OK but the EXE is only 1632 bytes -> the code was not emitted.
Variants, each checking b'\\xaa'*5000 in the produced EXE:

  PC5 = procedures called from the main block
  PA5 = unreferenced, declared `assembler;`
  PV5 = unreferenced, referenced by address (q := @_Q0)
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox  # noqa: E402


def packed(fill: str, total_bytes: int) -> str:
    n = total_bytes // 15
    return "\n".join("    db " + ", ".join([fill] * 15) for _ in range(n))


body = packed("0AAh", 19995)
proc_plain = f"procedure _Q0;\nbegin\n  asm\n{body}\n  end;\nend;"
proc_asm_dir = f"procedure _Q0; assembler;\nbegin\n  asm\n{body}\n  end;\nend;"

SRCS = {
    "PC5": f"program PC5;\n{proc_plain}\nbegin\n  _Q0;\n  asm\n  nop\n  end;\nend.\n",
    "PA5": f"program PA5;\n{proc_asm_dir}\nbegin\n  asm\n  nop\n  end;\nend.\n",
    "PV5": (f"program PV5;\n{proc_plain}\nvar q: pointer;\n"
            f"begin\n  q := @_Q0;\n  asm\n  nop\n  end;\nend.\n"),
}


def main():
    out = dosbox.compile_all("7.0", SRCS, timeout=900)
    for key in SRCS:
        if f"{key}.EXE" in out:
            exe = out[f"{key}.EXE"]
            print(f"OK   {key}  aa_run={bytes([0xAA]) * 5000 in exe} size={len(exe)}")
        else:
            log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
            err = [l.strip() for l in log.splitlines() if "Error" in l]
            print(f"FAIL {key}  {err[:2]}")


if __name__ == "__main__":
    main()
