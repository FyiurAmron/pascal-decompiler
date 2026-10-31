{ 0D57 P66xx Val site (line 4881): Val over a char element
  materialized through str_of_char. Game bytes:

    lea di,[bp-218h]; push ss; push di
    mov di,word ptr [bp-116h]
    mov al,byte ptr [bp+di-100h]
    push ax
    call far ptr str_of_char
    mov di,2D38h; push ds; push di
    call far ptr val_core
    mov word ptr [bp-118h],ax

  [bp-100h] is the A0 value-copy base, [bp-116h] the index,
  [bp-218h] the char temp; 2D38h is the global code word,
  [bp-118h] the value word. Only the source string and the
  code variable reach the core (probe val_probe.py); the
  value store follows. }

unit V;

interface

procedure P(A0: string; I: Word; var Code: Word);

implementation

procedure P(A0: string; I: Word; var Code: Word);
var
  V: Word;
begin
  Val(A0[I], V, Code);
end;

end.
