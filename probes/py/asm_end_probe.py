import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tests'))
import dosbox
six = ["{ Pascal short string at 0000h }",
 "    db 0Fh, 'NOSISZ ZE SOBA:'",
 "{ code-referenced Pascal short string at 0010h }",
 "    db 17h, 'STARY ZARDZEWIALY MIECZ'"]
variants = {
 # single end closes asm AND completes the assembler procedure
 "ONEEND": "program ONEEND;\n{$S-}\nprocedure TPD_CODE_PREFIX_00;\nassembler;\nasm\n" + "\n".join(six) + "\nend;\nbegin\n  TPD_CODE_PREFIX_00;\nend.\n",
 # with instructions, labels too
 "ONEEND2": "program ONEEND2;\n{$S-}\nprocedure TPD_CODE_PREFIX_00;\nassembler;\nasm\n  @L0001:\n    db 9Ah, 01h\n    pop bp\nend;\nbegin\n  TPD_CODE_PREFIX_00;\nend.\n",
}
out = dosbox.compile_all('7.0', variants, timeout=300)
for name in variants:
    print(name, 'OK' if f'{name}.EXE' in out else 'FAIL')
    if f'{name}.EXE' not in out:
        print(out.get(f'{name}.LOG', b'').decode('latin1','replace'))
