import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tests'))
import dosbox
def prog(pname, proc):
    return f'program {pname};\n{{$S-}}\nprocedure {proc};\nassembler;\nasm\nret\nend;\nend;\nbegin\n  {proc};\nend.\n'
variants = {
'N1': prog('N1', 'TPD_CODE_PREFIX_00'),
'N2': prog('N2', 'P'),
'N3': prog('N3', 'TPD_CODE_PREFIX_0'),
'N4': prog('N4', 'PREFIX00'),
}
out = dosbox.compile_all('7.0', variants, timeout=300)
for name in variants:
    print(name, 'OK' if f'{name}.EXE' in out else 'FAIL')
    if f'{name}.EXE' not in out:
        print(out.get(f'{name}.LOG', b'').decode('latin1','replace'))
