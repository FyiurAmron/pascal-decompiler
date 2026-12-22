program N12; {$S-} uses Dos; var R:Registers; begin R.AH:=9; Intr($21,R) end.
