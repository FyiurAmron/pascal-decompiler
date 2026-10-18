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
 # exact chunkbisect wrapper
 "BSEC": "program BSEC;\n{$S-}\nprocedure TPD_CODE_PREFIX_00;\nassembler;\nasm\n" + "\n".join(six) + "\nend;\nend;\nbegin\nTPD_CODE_PREFIX_00;\nend.\n",
 # same but program P, proc P
 "H2": "program H2;\n{$S-}\nprocedure P; assembler;\nasm\n" + "\n".join(six) + "\nend;\nend;\nbegin\nP;\nend.\n",
}
out = dosbox.compile_all("7.0", variants)
for name in variants:
    if name + ".EXE" in out:
        print(name, "OK")
    else:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(name, "FAIL:", [l for l in log.splitlines() if "Error" in l][:2])
