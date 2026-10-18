import sys
sys.path.insert(0, "tests")
import dosbox
variants = {
 "CALLED": "program CALLED;\nprocedure P; assembler;\nasm\nret\nend;\nbegin\nP;\nend.\n",
 "FRAMED": "program FRAMED;\nprocedure P;\nbegin\nasm\nret\nend;\nend;\nbegin\nP;\nend.\n",
 "UNCALLED": "program UNCALLED;\nprocedure P; assembler;\nasm\nret\nend;\nbegin\nend.\n",
}
out = dosbox.compile_all("7.0", variants)
for name in variants:
    if name + ".EXE" in out:
        print(name, "OK")
    else:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(name, "FAIL:", [l for l in log.splitlines() if "Error" in l][:2])
