{ PREFIX_26 alias search at 0xC2D5: `for I := 1 to
  20` (word counter, far body) over G0346
  (array[1..20] of 112-byte records, F0000: string[10]
  at offset 0); the body is an if-or whose first
  disjunct tests empty via the length byte and whose
  second compares the field against L2900. Game bytes:

    mov word [bp-0B08h],1; jmp BODY; inc word [bp-0B08h]
  BODY:
    mov ax,70h; mul word [bp-0B08h]
    mov di,ax              ; 8B F8
    cmp byte [di+2D6h],0
    je THEN
    mov ax,70h; mul word [bp-0B08h]
    mov di,ax              ; 8B F8
    add di,2D6h
    push ds; push di
    lea di,[bp-0B54h]; push ss; push di
    call far ptr str_eq
    je THEN
    jmp near PAST
  THEN: for-scan block; PAST: cmp I,20; je EXIT; jmp INC

  Allowed deviations: empty-test spelling (= '' vs
  Length = 0 vs [0] = #0), disjunct order, counter
  width, inner-block content. }

program S1;

type
  R = record
    F0: string[10];
    F1: string[100];
  end;

var
  T: array[1..20] of R;
  G: string;

procedure P(S: string);
var
  I: Word;
  A, B: string;
  J: Byte;
begin
  A := S;
  for I := 1 to 20 do
    if (T[I].F0 = '') or (T[I].F0 = A) then begin
      B := '';
      for J := 1 to Length(G) do
        B := B + Copy(G, J, 1);
    end;
end;

begin
  G := 'g';
  P('p');
end.
