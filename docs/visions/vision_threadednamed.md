(* Vision T26: the Copy operand threads through a named local.

   T1-T25 spell the operand as an expression temp in
   plus-order. The game reuses one slot across both twin
   sites with the accumulator opened first, which a named
   string local assigned once per site might reproduce:
     T := Copy(...); G := G + T;
   A named local keeps its slot for the whole procedure, so both
   sites thread through the same operand slot with no reopen. *)

procedure T26(AVar: Byte);
begin
  S := Copy(A[I], 3, Length(A[I]));
  GT[AVar].F0000 := GT[AVar].F0000 + S;
  S := Copy(A[I], 2, Length(A[I]));
  GT[AVar].F0000 := GT[AVar].F0000 + S;
end;
