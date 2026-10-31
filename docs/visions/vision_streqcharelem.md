{ 0D57 P6877: a char element compared against a string
  through str_of_char threaded into str_eq, split order
  (call first, second operand after). Game bytes:

    lea di,[bp-308h]; push ss; push di
    mov di,word ptr [bp-204h]
    mov al,byte ptr [bp+di-202h]
    push ax
    call far ptr str_of_char
    lea di,[bp-102h]; push ss; push di
    call far ptr str_eq
    jne @L68F8

  [bp-202h] is the A1 value-copy base, [bp-204h] the loop
  counter, [bp-102h] the A0 value-copy base; the result
  pointer stays on the stack across the second arm. C6 in
  probes/py/charelem_probe.py reproduces the full 155-byte
  body with only the three linked-call fixups differing. }

unit V;

interface

function P6877(A0: string; A1: string): Word;

implementation

function P6877(A0: string; A1: string): Word;
var
  I, Count: Word;
begin
  Count := 0;
  for I := 1 to Length(A1) do
    if A1[I] = A0 then Count := Count + 1;
  P6877 := Count;
end;

end.
