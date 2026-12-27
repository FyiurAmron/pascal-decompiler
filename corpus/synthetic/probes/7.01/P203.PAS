program R3;
type TRec = record A, B, C: Word; S: string[8]; end;
var T: array[1..210] of TRec;
    I: Byte;
    Z: array[0..1200] of Byte;
procedure F; far;
begin
  I := 1;
  while I <= 200 do begin
    T[I].B := 2;
    T[I].S := 'ks332;';
    T[I].A := 40;
    Z[I + 1000] := 0;
    T[I].C := 0;
    I := I + 1;
  end;
  I := 1;
  while I <= 200 do begin
    T[I].A := 20 * T[I].B;
    Z[I + 1000] := 1;
    I := I + 1;
  end;
end;
begin
  F;
end.
