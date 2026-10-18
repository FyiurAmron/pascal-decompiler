import sys
sys.path.insert(0, "tests")
import dosbox
variants = {
 "C1": "program C1;\nprocedure P; assembler;\nasm\n{ hello }\ndb 0Fh, 4Eh\nret\nend;\nbegin\nP;\nend.\n",
 "C2": "program C2;\nprocedure P; assembler;\nasm\ndb 0Fh, 4Eh\nret\n{ tail }\nend;\nbegin\nP;\nend.\n",
 "C3": "program C3;\nprocedure P; assembler;\nasm\n{ hello }\nret\nend;\nbegin\nP;\nend.\n",
}
out = dosbox.compile_all("7.0", variants)
for name in variants:
    if name + ".EXE" in out:
        print(name, "OK")
    else:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(name, "FAIL:", [l for l in log.splitlines() if "Error" in l][:2])
