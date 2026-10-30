(* Vision T24: the twin sites are one three-operand concatenation.

   T1-T23 spell the twin as two sequential statements in
   plus-order (operand shallower than the accumulator). The
   game keeps the operand deeper than the accumulator,
   which one expression evaluated left to right might
   produce:
     G := G + Copy(...) + Copy(...)
   with the accumulator live across the whole statement and each
   Copy result threaded through the same operand slot. *)

procedure T24(AVar: Byte);
begin
  GT[AVar].F0000 := GT[AVar].F0000
    + Copy(A[I], 3, Length(A[I]))
    + Copy(A[I], 2, Length(A[I]));
end;
