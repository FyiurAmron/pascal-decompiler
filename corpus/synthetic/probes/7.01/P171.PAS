program Q1;
type Str8 = string[8];
type PS = ^Str8;
var P: PS;
var S: string;
procedure F; far;
begin
  P^ := 'lit';
  S := P^;
end;
begin
  New(P);
  F;
end.
