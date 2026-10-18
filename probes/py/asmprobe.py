import sys
sys.path.insert(0, "tests")
import dosbox
variants = {
 # A: db with string literal in assembler proc
 "ASMP1": "program ASMP1;\nprocedure P; assembler;\nasm\ndb 0Fh, 'NOSISZ ZE SOBA:'\nend;\nend.\n",
 # B: label in assembler proc
 "ASMP2": "program ASMP2;\nprocedure P; assembler;\nasm\n@L0001:\nret\nend;\nend.\n",
 # C: db numeric only in assembler proc
 "ASMP3": "program ASMP3;\nprocedure P; assembler;\nasm\ndb 0Fh, 4Eh, 4Fh\nend;\nend.\n",
 # D: label + db literal in assembler proc
 "ASMP4": "program ASMP4;\nprocedure P; assembler;\nasm\n@L0001:\ndb 0Fh, 'AB'\nret\nend;\nend.\n",
}
out = dosbox.compile_all("7.0", variants)
for name in variants:
    if name + ".EXE" in out:
        print(name, "OK")
    else:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(name, "FAIL:", [l for l in log.splitlines() if "Error" in l][:2])
