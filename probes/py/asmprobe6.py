import sys
sys.path.insert(0, "tests")
import dosbox
six = ["{ Pascal short string at 0000h }",
 "    db 0Fh, 'NOSISZ ZE SOBA:'",
 "{ code-referenced Pascal short string at 0010h }",
 "    db 17h, 'STARY ZARDZEWIALY MIECZ'",
 "{ code-referenced Pascal short string at 0028h }",
 "    db 13h, 'OKRAGLA MALA TARCZA'"]
def prog(name, head, blines):
    return (f"program {name};\n" + head + "procedure P; assembler;\nasm\n"
            + "\n".join(blines) + "\nret\nend;\nbegin\nP;\nend.\n")
variants = {
 "D1": prog("D1", "", six),
 "D2": prog("D2", "{$S-}\n", six),
}
out = dosbox.compile_all("7.0", variants)
for name in variants:
    if name + ".EXE" in out:
        print(name, "OK")
    else:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(name, "FAIL:", [l for l in log.splitlines() if "Error" in l][:2])
