program WGp;
{$G+}
var T: Text; B: ShortInt; W2: Word;
begin
  Assign(T, '');
  Rewrite(T);
  writeln(T, 'This is a long string constant here', $2DF - W2 + B);
  Close(T);
end.
