program RD701;
var
  f: Text;
  b: Byte;
  w: Word;
  i: Integer;
  l: LongInt;
  s: ShortInt;
  r: Real;
  c: Char;
begin
  Assign(f, 'A');
  Reset(f);
  Read(f, b);
  Read(f, w);
  Read(f, i);
  Read(f, l);
  Read(f, s);
  Read(f, r);
  Read(f, c);
  ReadLn(f, i);
  ReadLn(f, b);
  Close(f);
  if Eof(f) then w := 1;
  if Eoln(f) then w := 2;
  if SeekEof(f) then w := 3;
  l := i * l;
  l := l div i;
end.
