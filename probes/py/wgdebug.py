import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
srcs = {"WGm": "program WGm;\nvar T: Text;\nbegin\n  Assign(T, '');\n  Close(T);\nend.\n"}
out = dosbox.compile_all("7.0", srcs, timeout=600)
print("keys:", list(out))
for k, v in out.items():
    print(k, len(v))
