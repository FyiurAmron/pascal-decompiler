unit B;
interface
procedure FOO; far;
procedure BENT;
implementation
{$L B.OBJ}
procedure FOO; external;
procedure BENT; external;
end.
