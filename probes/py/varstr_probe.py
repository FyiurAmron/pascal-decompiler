"""String parameter type identity for `var` slots.

TPC 7.0 requires exact type identity for `var` parameters, so
a sized actual cannot satisfy an open `var string` slot (and the
reverse fails too). A sized `var string[N]` parameter cannot be
spelled inline at all; only a named type alias declares one.

VS1: `G: string[80]` to `var s: string`      -> mismatch
VS2: `G: string` to `var s: string`          -> ok
VS3: `G: string` to `var s: T80`             -> mismatch
VS4: `G: string[80]` to value `s: string`    -> ok
VS5: anonymous `G: string[80]` to `var s: T80` -> mismatch
VS6: `var s: string[80]` inline declaration  -> syntax error
VS7: `G: T80` to `var s: T80`                -> ok

The renderer therefore declines a sized actual for an open `var
string` slot (`_param_arg_text`), and the P47F5 call site must
wait for a capacity-typed parameter declaration (a named alias)
before it can convert.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox

CANDS = {
    "VS1": "program VS1;\nvar G: string[80];\n"
           "procedure Q(var s: string);\nbegin\n  s := 'x';\nend;\n"
           "begin\n  Q(G);\nend.\n",
    "VS2": "program VS2;\nvar G: string;\n"
           "procedure Q(var s: string);\nbegin\n  s := 'x';\nend;\n"
           "begin\n  Q(G);\nend.\n",
    "VS3": "program VS3;\ntype T80 = string[80];\nvar G: string;\n"
           "procedure Q(var s: T80);\nbegin\n  s := 'x';\nend;\n"
           "begin\n  Q(G);\nend.\n",
    "VS4": "program VS4;\nvar G: string[80];\n"
           "procedure Q(s: string);\nbegin\n  s := 'x';\nend;\n"
           "begin\n  Q(G);\nend.\n",
    "VS5": "program VS5;\ntype T80 = string[80];\nvar G: string[80];\n"
           "procedure Q(var s: T80);\nbegin\n  s := 'x';\nend;\n"
           "begin\n  Q(G);\nend.\n",
    "VS6": "program VS6;\nvar G: string[80];\n"
           "procedure Q(var s: string[80]);\nbegin\n  s := 'x';\nend;\n"
           "begin\n  Q(G);\nend.\n",
    "VS7": "program VS7;\ntype T80 = string[80];\nvar G: T80;\n"
           "procedure Q(var s: T80);\nbegin\n  s := 'x';\nend;\n"
           "begin\n  Q(G);\nend.\n",
}

EXPECTED = {
    "VS1": "mismatch",
    "VS2": "ok",
    "VS3": "mismatch",
    "VS4": "ok",
    "VS5": "mismatch",
    "VS6": "syntax",
    "VS7": "ok",
}


def main():
    out = dosbox.compile_all("7.01", CANDS, timeout=600)
    good = True
    for name in CANDS:
        if name + ".EXE" in out:
            got = "ok"
        else:
            log = out.get(name + ".LOG", b"").decode("latin1", "replace")
            line = next((l for l in log.splitlines() if "Error" in l), "")
            if "Error 89" in line:
                got = "syntax"
            else:
                got = "mismatch"
        print(name, got)
        if got != EXPECTED[name]:
            good = False
    print("VARSTR-PROBE-OK" if good else "VARSTR-PROBE-FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())
