{ 0D57 P4468 x2: str_eq with a call-result operand, no temp
  assignback. Game bytes (both sites identical modulo the
  jne target):

    lea di,[bp-54h]; push ss; push di
    lea di,[bp-160h]; push ss; push di
    push word ptr [bp+0Ah]
    push cs; call near ptr P6912
    call far ptr str_eq
    jne L450D / L45CF

  [bp-54h] is L84 (local string[80]); [bp+0Ah] is A2;
  P6912 is function (Word): string (interface, hence far;
  called push-cs + near-call, returns retf 2). The parked
  first push plus the hidden result pointer left on the
  stack feed str_eq directly. }

unit V;

interface

function F(X: Word): string;

implementation

function F(X: Word): string;
var
  T: string;
begin
  Str(X, T);
  F := T;
end;

procedure P(A2: Word; var A3: Byte);
var
  L84: string[80];
begin
  L84 := '';
  if L84 = F(A2) then A3 := 1;
end;

end.
