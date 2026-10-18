unit B;
interface
procedure BENT;
implementation
procedure FOO; far; external;
{$L B.OBJ}
procedure BENT; external;
end.
