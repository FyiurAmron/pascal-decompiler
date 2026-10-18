import sys
sys.path.insert(0, "tests")
import dosbox
variants = {
 "S1": "program S1;\n{$S-}\nprocedure P; assembler;\nasm\ndb 0Fh, 4Eh\nret\nend;\nbegin\nP;\nend.\n",
 "S2": "program S2;\n{$S-}\nprocedure P; assembler;\nasm\n@L0001:\nret\nret\nend;\nbegin\nP;\nend.\n",
 "S3": "program S3;\nprocedure P; assembler;\nasm\ndb 0Fh, 4Eh\nret\nend;\n{$S+}\nbegin\nP;\nend.\n",
}
out = dosbox.compile_all("7.0", variants)
for name in variants:
    if name + ".EXE" in out:
        print(name, "OK")
    else:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(name, "FAIL:", [l for l in log.splitlines() if "Error" in l][:2])
