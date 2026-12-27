program R4;
var S, T: string;
procedure P(A0: string; var A1: string);
var L512: string;
begin
  A0 := A1;
  while L512 <> ' ' do begin
    L512 := Copy(A0, Length(A0), 1);
  end;
  A1 := A0;
end;
begin
    S := 'abcdef'; P(S, T);
end.
