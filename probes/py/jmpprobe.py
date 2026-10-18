import sys
sys.path.insert(0, "tests")
import dosbox
variants = {
 "JN1": "program JN1;\nprocedure P; assembler;\nasm\n  jmp near @L01\n  nop\n@L01:\n  ret\nend;\nbegin\nP;\nend.\n",
 "JN2": "program JN2;\nprocedure P; assembler;\nasm\n  je near @L01\n  nop\n@L01:\n  ret\nend;\nbegin\nP;\nend.\n",
 "JN3": "program JN3;\nprocedure P; assembler;\nasm\n  jmp short @L01\n  nop\n@L01:\n  ret\nend;\nbegin\nP;\nend.\n",
}
out = dosbox.compile_all("7.0", variants, timeout=300)
for name in variants:
    if f"{name}.EXE" in out:
        exe = out[f"{name}.EXE"]
        from tpdecomp.mz import parse_mz
        from tpdecomp.disasm import disassemble as dis
        mz = parse_mz(exe)
        ins = [x for x in dis(mz.image, 0, set()) if 0 <= x.addr < mz.ip]
        print(name, "OK:", [(hex(x.addr), x.text) for x in ins])
    else:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        print(name, "FAIL:", [l for l in log.splitlines() if "Error" in l][:2])
