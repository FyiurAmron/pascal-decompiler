program RC7;
var F: Text; C: Char; B: Byte; G: Word;
procedure P;
var L: Byte; LC: Char; Pad: Byte;
begin
  Assign(F, 'x');
  Reset(F);
  repeat
    ReadLn(LC);
  until (LC = 't') or (LC = 'n');
  case LC of
    't': G := 1;
  end;
end;
begin
  P;
end.
