program T;
var g: integer;
procedure P(a, b: integer; var c: longint; s: string);
begin g := a + b; c := g; WriteLn(s); end;
function F(x: longint): longint;
begin F := x + 1 end;
var l: longint;
begin P(1, 2, l, 'hi'); l := F(l); WriteLn(l); end.
