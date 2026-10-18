import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tests'))
import dosbox

def prog(name, body):
    return '\n'.join([
        f'program {name};',
        '{$S-}',
        'procedure TPD_CODE_PREFIX_00;',
        'assembler;',
        'asm',
        body,
        'end;',
        'end;',
        'begin',
        '  TPD_CODE_PREFIX_00;',
        'end.',
        '',
    ])

variants = {
    'DBONLY': prog('DBONLY', "    db 0Fh, 4Eh"),
    'DBCMT': prog('DBCMT', '{ note }\n    db 0Fh, 4Eh'),
    'RETONLY': prog('RETONLY', 'ret'),
    'DBRET': prog('DBRET', '    db 0Fh, 4Eh\nret'),
    'LBLRET': prog('LBLRET', '  @L0001:\nret'),
    'LBLDBRET': prog('LBLDBRET', '  @L0001:\n    db 0Fh, 4Eh\nret'),
    'STRLIT': prog('STRLIT', "{ note }\n    db 0Fh, 'NOSISZ ZE SOBA:'\nret"),
}
out = dosbox.compile_all('7.0', variants, timeout=300)
for name in variants:
    if f'{name}.EXE' in out:
        print(f'{name}: OK')
    else:
        log = out.get(f'{name}.LOG', b'').decode('latin1', 'replace')
        errs = [x for x in log.splitlines() if 'Error' in x][:3]
        print(f'{name}: FAIL {errs}')
