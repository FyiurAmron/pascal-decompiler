{ 13ED Read-into-table sites (lines 1740/1765): Read with
  the value parked in cl across a mul-index computation.
  Game bytes (site 1):

    lea di,[bp-202h]; push ss; push di
    call far ptr text_read_int
    db $8A,$C8 (mov cl,al)
    mov al,byte ptr [bp-101h]; xor ah,ah
    mov dx,22h; mul dx
    db $8B,$F8 (mov di,ax)
    mov byte ptr [di+31C9h],cl
    call far ptr text_readln
    call far ptr io_check

  [bp-202h] is the frame Text file, [bp-101h] the byte
  counter; the value parks in cl while ax builds the
  34-stride index. Site 2 stores a word at stride 2. The
  $8B is proven codegen in mul idioms (codegenidx CI1);
  the $8A call-result park is the open question this
  vision probes. }

unit V;

interface

type
  Rec = record
    B: Byte;
    Pad: array[1..33] of Byte;
  end;

var
  F: Text;
  T: array[1..40] of Rec;

procedure P(I: Byte);

implementation

procedure P(I: Byte);
begin
  Read(F, T[I].B);
end;

end.
