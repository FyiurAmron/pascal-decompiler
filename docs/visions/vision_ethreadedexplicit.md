(* Vision E14: the E temp opens explicit under neighboring code.

   E1-E13 lower `F70 := 'txkarcz' + F70` with an implicit
   scratch (one push pair into str_copy), while the game
   pushes `lea [bp-192h]` as an explicit copy dest. The
   threaded twins (T22) open their temps explicit in a
   multi-statement procedure, so E14 adds a neighboring
   string statement; E16 adds a Copy call inside the
   expression; E17 spells Concat, which the twins proved
   lowers on its own temps. *)

procedure E14;
begin
  T := S;
  F70 := 'txkarcz' + F70;
end;
