import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tests'))
import dosbox
variants = {
'SBEFORE': 'program SBEFORE;\n{$S-}\nprocedure P; assembler;\nasm\nret\nend;\nbegin\nP;\nend.\n',
'SAFTER': 'program SAFTER;\nprocedure P; assembler;\nasm\nret\nend;\n{$S-}\nbegin\nP;\nend.\n',
}
out = dosbox.compile_all('7.0', variants, timeout=300)
for name in variants:
    print(name, 'OK' if f'{name}.EXE' in out else 'FAIL')
    if f'{name}.EXE' not in out:
        print(out.get(f'{name}.LOG', b'').decode('latin1','replace'))
