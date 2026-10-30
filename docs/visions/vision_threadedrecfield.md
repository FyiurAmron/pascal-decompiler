(* Vision T22: threaded acc over an indexed record field.

   Game twin sites lower
     G1270[L1].F0000 := G1270[L1].F0000 + Copy(A[I], K, Length(A[I]))
   with the accumulator temp and the Copy operand temp pooled
   (each twin reuses the other's scratch, 2 live temps total).
   T1-T19 spell G as a plain string array; T22 spells G as
   an array of records with a string field, the shape the
   game actually uses, with both twins sequential. *)

type
  Rec20 = record
    F: string;
  end;

var
  GR: array[1..5] of Rec20;

procedure T22(AVar: Byte);
begin
  GR[AVar].F := GR[AVar].F + Copy(L65E[L2], 2, Length(L65E[L2]));
  GR[AVar].F := GR[AVar].F + Copy(L692[L3], 3, Length(L692[L3]));
end;
