import sys
sys.path.insert(0, "tests")
import dosbox
variants = {
 "E1": "program E1;\nprocedure P; assembler;\nasm\nret\ndb 0Fh, 4Eh\nend;\nbegin\nP;\nend.\n",
 "E2": "program E2;\nprocedure P; assembler;\nasm\nL1:\nret\nend;\nbegin\nP;\nend.\n",
 "E3": "program E3;\nprocedure P; assembler;\nasm\n@L0001:\nret\nret\nend;\nbegin\nP;\nend.\n",
 "E4": "program E4;\nprocedure P; assembler;\nasm\ndb 0Fh, 4Eh\nret\nend;\nbegin\nP;\nend.\n",
 "E5": "program E5;\nprocedure P;\nbegin\nasm\n@L0001:\nret\nend;\nend;\nbegin\nP;\nend.\n",
}
out = dosbox.compile_all("7.0", variants)
for name in variants:
    if name + ".EXE" in out:
        print(name, "OK")
    else:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(name, "FAIL:", [l for l in log.splitlines() if "Error" in l][:2])
