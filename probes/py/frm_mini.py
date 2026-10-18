import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
tests = {
    "T1": "unit T1;\ninterface\nprocedure P(S: string[20]);\n"
          "implementation\nprocedure P(S: string[20]);\nbegin end;\nend.\n",
    "T2": "unit T2;\ninterface\ntype S20 = string[20];\n"
          "procedure P(S: S20);\n"
          "implementation\nprocedure P(S: S20);\nbegin end;\nend.\n",
}
out = dosbox.compile_all("7.01", tests, timeout=600)
for k in sorted(out):
    v = out[k]
    print(k, len(v), repr(v[:120]))
