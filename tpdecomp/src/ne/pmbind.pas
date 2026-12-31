program PMBind;
{ Bind compiler code to OMF units before BPC performs the final link.
  PMBIND.TXT lists unit name, initialization offset (-1 if absent),
  code size and (source offset, destination offset, length) triples.
  The object owns the fixups and the code outside the listed regions. }
{$I+,R+,S+}
var
  Plan: Text;
  Src, Dest: File;
  Name: string[8];
  Header: array[0..23] of Word;
  Init, Size, S, D, N, Entry, SrcBase, DestBase, SrcSize: LongInt;
  Buf: array[1..16384] of Byte;

function CodeBase(var F: File): LongInt;
begin
  BlockRead(F, Header, SizeOf(Header));
  if (Header[0] <> $5054) or (Header[1] <> $5155) or
     (Header[16] <> 0) then Halt(2);
  CodeBase := ((LongInt(Header[15]) + 15) div 16) * 16
end;

begin
  Assign(Plan, 'PMBIND.TXT');
  Reset(Plan);
  while not Eof(Plan) do begin
    ReadLn(Plan, Name);
    ReadLn(Plan, Init);
    ReadLn(Plan, Size);
    Assign(Dest, Name + '.TPP');
    Reset(Dest, 1);
    DestBase := CodeBase(Dest);
    if (Header[17] <> Size) or (Header[8] <> Header[7] + 8) then Halt(3);
    if Init >= 0 then begin
      { Entry zero names the unit initializer, relative to block zero. }
      if Init >= Size then Halt(4);
      Seek(Dest, Header[6] + 4);
      Entry := 0;
      BlockWrite(Dest, Entry, 2);
      BlockWrite(Dest, Init, 2)
    end;
    SrcBase := 0;
    repeat
      ReadLn(Plan, S, D, N);
      if N <> 0 then begin
        if SrcBase = 0 then begin
          Assign(Src, 'TPD0' + Copy(Name, 2, 3) + '.TPP');
          Reset(Src, 1);
          SrcBase := CodeBase(Src);
          SrcSize := Header[17]
        end;
        if (S < 0) or (D < 0) or (N < 0) or (N > SizeOf(Buf)) or
           (S + N > SrcSize) or (D + N > Size) then Halt(5);
        Seek(Src, SrcBase + S);
        BlockRead(Src, Buf, N);
        Seek(Dest, DestBase + D);
        BlockWrite(Dest, Buf, N)
      end
    until N = 0;
    if SrcBase <> 0 then Close(Src);
    Close(Dest)
  end;
  Close(Plan)
end.
