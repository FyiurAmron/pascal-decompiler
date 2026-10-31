{ 0D57 P1F34 ReadLn site (line 1549): ReadLn into a far
  var-string parameter. Game bytes:

    mov di,2B32h; push ds; push di
    les di,[bp+6]; push es; push di
    mov ax,0FFh; push ax
    call far ptr text_read_str
    call far ptr text_readln
    call far ptr io_check

  2B32h is the global Text file, [bp+6] the A3 var-string
  slot. A value string would read into its frame copy (lea
  arm); les names the caller's variable directly. }

unit V;

interface

var
  F: Text;

procedure P(var A3: string);

implementation

procedure P(var A3: string);
begin
  ReadLn(F, A3);
end;

end.
