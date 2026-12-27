program NESTEX;
var S: string;
var G, I, J, K: Integer;
var F: Text;
label LN;
begin
  Assign(F, 'x');
  Rewrite(F);
  S := 'POWROT';
  G := 3;
  if S = 'POWROT' then begin
    if G > -10 then goto LN;
    G := G + 10;
    WriteLn(F, '0123456789ABCDEF');
    I := I - 1;
    J := J + 10;
    K := K + 10;
  end;
LN:
  WriteLn(F, 'done');
end.
