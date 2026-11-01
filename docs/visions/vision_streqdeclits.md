{ PREFIX_08 at 0x13E0: (A0: string; var A1: Word)
  with five sequential ifs comparing the value-param
  copy against cs literals and storing 1..5 into A1.
  Literals 'dd;','d;',';','u;','uu;' at
  cs:13D0/13D4/13D7/13D9/13DC. Game bytes per site:

    lea di,[bp-100h]; push ss; push di
    mov di,LIT; push cs; push di
    call far ptr str_eq
    jne NEXT
    les di,[bp+4]; mov word es:[di],N

  Allowed deviations: param mode spelling (value copies
  in the prologue; the reconstruction spells const with
  the copy raw), store width, literal set. }

program D1;

procedure P(A0: string; var A1: Word);
begin
  if A0 = 'dd;' then A1 := 1;
  if A0 = 'd;' then A1 := 2;
  if A0 = ';' then A1 := 3;
  if A0 = 'u;' then A1 := 4;
  if A0 = 'uu;' then A1 := 5;
end;

var
  W: Word;

begin
  P('dd;', W);
end.
