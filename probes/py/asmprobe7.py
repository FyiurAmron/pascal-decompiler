import sys
sys.path.insert(0, "tests")
import dosbox
variants = {
 "BIG1": "program BIG1;\nprocedure P; assembler;\nasm\n" + "nop\n" * 3500 + "end;\nbegin\nP;\nend.\n",
 "BIG2": "program BIG2;\nprocedure P; assembler;\nasm\n" + "db 0Fh, 'ABCDEFGHIJKLMNOP'\n" * 300 + "end;\nbegin\nP;\nend.\n",
}
out = dosbox.compile_all("7.0", variants, timeout=300)
for name in variants:
    if name + ".EXE" in out:
        print(name, "OK")
    else:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(name, "FAIL:", [l for l in log.splitlines() if "Error" in l][:2])
