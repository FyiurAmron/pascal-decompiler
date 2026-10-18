{ tpdecomp: reconstructed from hello.exe (Turbo Pascal 7.0) }
{ dropped synthetic code: System init call, main frame (push/pop bp), stack check, Halt epilogue }
{ pre-entry code-segment bytes are emitted at the start of the main block }
program Hello;
uses TPD0004;
var
  { Synthetic globals reproduce the original data-segment layout;
    names encode original ds offsets. TPC 7.0 starts
    data at ds:0052h with file I/O and ds:0050h otherwise.
    F names mark unreferenced gaps; their types are layout-only
    placeholders, not recovered declarations. }
  F0052: array[0..255] of Byte; { unreferenced gap at ds:0052h }
  G0152: Text; { ds:0152h }
begin
  WriteLn(G0152, 'Hi');
end.
