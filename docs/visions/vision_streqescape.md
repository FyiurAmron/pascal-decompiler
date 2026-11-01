{ PREFIX_24 loops at 0x9707 (exit 0x9793) and 0x9CD8
  (exit 0x9D45): repeat-read loops ending in a compound
  until whose first disjunct jumps taken to the exit.
  Game bytes (loop2; loop1 uses je-exit+jmp-top for the
  -139 back edge):

    lea di,[bp-50Ah]; push ss; push di
    lea di,[bp-30Ah]; push ss; push di
    call far ptr str_eq
    je EXIT
    lea di,[bp-50Ah]; push ss; push di
    lea di,[bp-40Ah]; push ss; push di
    call far ptr str_eq
    jne TOP

  A lone `if A = B then Break` lowers to skip-over-jump
  (E1 in probes/py/streqescape_probe.py), so the escape
  belongs to the until. Allowed deviations: disjunct
  order, goto-escape plus simple until, boolean-eval
  directive, operand widths. }

program O1;

var
  F: Text;

procedure P(B, C: string);
var
  A: string;
begin
  repeat
    ReadLn(F, A);
  until (A = B) or (A = C);
end;

begin
  Assign(F, 'tn.dat');
  Reset(F);
  P('b', 'c');
  Close(F);
end.
