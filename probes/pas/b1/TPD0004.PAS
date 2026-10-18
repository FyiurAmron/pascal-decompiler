unit TPD0004;
{ System unit segment: binary object kept for linking, never decoded }
{ stock code match: System (7.0, 7.01, BPL 1.6) }
interface
procedure TPDR0004;
procedure TPDR007E;
{$L TPD0004.OBJ}
implementation
procedure TPDR0004; external;
procedure TPDR007E; external;
end.
