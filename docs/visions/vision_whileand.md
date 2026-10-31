{ 0D57 P22FD 0x2369: while-and search loop over a
  pointer table. Game bytes (init, entry, body, test):

    mov word [bp-30Eh], 1
    jmp L236F
  body:
    inc word [bp-30Eh]
  L236F:
    mov di, [bp-30Eh]; shl di, 1; shl di, 1
    les di, [di+3048h]; push es; push di
    lea di, [bp-200h]; push ss; push di
    call far ptr str_eq
    jne L238C; jmp L2393
  L238C:
    cmp word [bp-30Eh], 64h
    jne body
  L2393: ...

  [bp-30Eh] is L782 (Word counter); [bp-200h] is A2's
  open value-temp; G3048 is a dword table of string
  records; the exit opens a far-else param-cond. }

unit V1;

interface

type
  PEntry = ^TEntry;
  TEntry = record
    F0000: string;
  end;

var
  T: array[0..100] of PEntry;

procedure P(A0: Byte; A1, A2: string; A3: string);

implementation

procedure P(A0: Byte; A1, A2: string; A3: string);
var
  K: Word;
begin
  K := 1;
  while (T[K]^.F0000 <> A2) and (K <> 100) do
    Inc(K);
end;

end.
