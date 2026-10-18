{ rebuilt stand-in for the minted Crt1 unit (patched Crt) of the
  decompiler's bundle mode; kept in source form, so ClrScr forwards
  to stock Crt }
unit Crt1;
interface
procedure ClrScr;
implementation
uses Crt;
procedure ClrScr;
begin
  Crt.ClrScr;
end;
end.
