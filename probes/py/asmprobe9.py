import sys
sys.path.insert(0, "tests")
import dosbox
variants = {
 "G1": "program G1;\nprocedure TPD_CODE_PREFIX_00; assembler;\nasm\nret\nend;\nbegin\nTPD_CODE_PREFIX_00;\nend.\n",
 "G2": "program G2;\nprocedure TPD_CODE_P; assembler;\nasm\nret\nend;\nbegin\nTPD_CODE_P;\nend.\n",
 "G3": "program G3;\nprocedure TPDCODEPREFIX00; assembler;\nasm\nret\nend;\nbegin\nTPDCODEPREFIX00;\nend.\n",
}
out = dosbox.compile_all("7.0", variants)
for name in variants:
    if name + ".EXE" in out:
        print(name, "OK")
    else:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(name, "FAIL:", [l for l in log.splitlines() if "Error" in l][:2])
