import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
stmts = "writeln(T, 'This is a long string constant here', $2DF - W2 + B);"
srcs = {
 "WGm": f"program WGm;\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n  Assign(T, '');\n  Rewrite(T);\n  {stmts}\n  Close(T);\nend.\n",
}
out = dosbox.compile_all("7.0", srcs, timeout=600)
print(out.get("WGm.LOG", b"").decode("latin1", "replace")[-400:])
