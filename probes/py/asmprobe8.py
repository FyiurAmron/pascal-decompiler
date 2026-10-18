import sys
sys.path.insert(0, "tests")
import dosbox
six = ["{ Pascal short string at 0000h }",
 "    db 0Fh, 'NOSISZ ZE SOBA:'",
 "{ code-referenced Pascal short string at 0010h }",
 "    db 17h, 'STARY ZARDZEWIALY MIECZ'",
 "{ code-referenced Pascal short string at 0028h }",
 "    db 13h, 'OKRAGLA MALA TARCZA'"]
variants = {
 # exact six lines, no trailing instruction
 "F1": "program F1;\nprocedure P; assembler;\nasm\n" + "\n".join(six) + "\nend;\nbegin\nP;\nend.\n",
 # same but ends with ret
 "F2": "program F2;\nprocedure P; assembler;\nasm\n" + "\n".join(six) + "\nret\nend;\nbegin\nP;\nend.\n",
 # six db lines without comments, no ret
 "F3": "program F3;\nprocedure P; assembler;\nasm\n" + "\n".join(six[1::2]) + "\nend;\nbegin\nP;\nend.\n",
}
out = dosbox.compile_all("7.0", variants)
for name in variants:
    if name + ".EXE" in out:
        print(name, "OK")
    else:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(name, "FAIL:", [l for l in log.splitlines() if "Error" in l][:2])
