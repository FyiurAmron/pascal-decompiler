import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tests'))
import dosbox
variants = {
'NOS': 'program NOS;\nprocedure P; assembler;\nasm\nret\nend;\nbegin\nP;\nend.\n',
'SCOPE': 'program SCOPE;\nprocedure P; assembler;\nasm\nret\nend;\nbegin\nP;\nend.\n',
'UNITOK': 'unit UNITOK;\ninterface\nprocedure P;\nimplementation\nprocedure P; assembler;\nasm\nret\nend;\nend.\n',
'CALLER': 'program CALLER;\nprocedure P; assembler;\nasm\nret\nend;\nbegin\nP;\nend.\n',
'DBBEGIN': 'program DBBEGIN;\nprocedure P;\nbegin\nasm\ndb 0Fh, 4Eh\nret\nend;\nend;\nbegin\nP;\nend.\n',
}
out = dosbox.compile_all('7.0', variants, timeout=300)
for name, src in variants.items():
    if f'{name}.EXE' in out or f'{name}.TPU' in out:
        print(name, 'OK')
    else:
        log = out.get(f'{name}.LOG', b'').decode('latin1','replace')
        print(name, 'FAIL')
        print(log)
        print('---')
