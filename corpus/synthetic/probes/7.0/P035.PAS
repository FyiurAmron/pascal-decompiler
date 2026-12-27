program BSH;
var x: LongInt; c: Byte;
begin
  x := 1;
  Writeln(x shl 0);
  Writeln(x shr 0);
  Writeln(x shl 1);
  Writeln(x shr 1);
  Writeln(x shl 7);
  Writeln(x shr 7);
  Writeln(x shl 8);
  Writeln(x shr 8);
  Writeln(x shl 15);
  Writeln(x shr 15);
  Writeln(x shl 16);
  Writeln(x shr 16);
  Writeln(x shl 17);
  Writeln(x shr 17);
  Writeln(x shl 23);
  Writeln(x shr 23);
  Writeln(x shl 24);
  Writeln(x shr 24);
  Writeln(x shl 31);
  Writeln(x shr 31);
  c := 17;
  Writeln(x shl c);
  Writeln(x shr c);
end.
