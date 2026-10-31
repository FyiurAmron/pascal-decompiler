{ PREFIX_22 0x9100: frame-frame str_eq repeat whose second
  side is never defined in-proc. Game bytes:

    lea di,[bp-4Ah]; push ss; push di
    lea di,[bp-92h]; push ss; push di
    call far ptr str_eq
    jne L90E3

  [bp-4Ah] is L74 (string[70], bounded-copy cap 70);
  [bp-92h] is read only here and as P47F5's var-arg at
  0x90D8 (procedure P47F5(A0: Boolean; A1: string;
  var A2: string), TPD0D57.PAS:300), which fills it
  through the open var-param before the loop. No length
  store, no bounded copy, no scalar access touches
  [bp-92h] in 0x9029..0x9289. Contiguity guess: the side
  fills Pad2 ([75..146]) exactly, string[71], length byte
  at the deep end like L74. }

program V1;

{$V-}

var
  F: Text;

procedure P(B0: Boolean; B1: string; var B2: string);
begin
  B2 := B1;
end;

procedure Q;
var
  X, Y, Z: Byte;
  A: string[70];
  B: string[71];
begin
  Y := 1;
  Z := 2;
  A := 'x';
  P(True, 'lit' + A, B);
  repeat
    ReadLn(F, A);
  until A = B;
end;

begin
  Assign(F, 'f');
  Reset(F);
  Q;
end.
