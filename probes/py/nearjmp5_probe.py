"""Probe 7.01 jmp override syntax (near/short), contesting the log.

The analysis-log claims 'there is no near/short override syntax
(both are rejected)'. Test it directly: `jmp near L`, `jmp short
L` must each compile (or fail loudly) before we resort to the
db+dw forced-near spelling. Run: TMPDIR=build/tmp PYTHONPATH=.:tests
python3 probes/py/nearjmp5_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox

CASES = {
    "NJR": "label L1; var W: Word; begin asm jmp near L1 end; W := 1; L1: W := 2; end.",
    "NJF": "label L1; var W: Word; begin asm jmp short L1 end; W := 1; L1: W := 2; end.",
    "NJP": "label L1; var W: Word; begin asm jmp near ptr L1 end; W := 1; L1: W := 2; end.",
}

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {name: "program %s; %s" % (name, src)
                                      for name, src in CASES.items()})
    for name in CASES:
        ok = name + ".EXE" in out
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        line = next((l.strip() for l in log.splitlines()
                     if "Error" in l or "Fatal" in l), "")
        print(name, "OK" if ok else "FAILED", line[:100])
