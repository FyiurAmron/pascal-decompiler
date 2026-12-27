program MAIN; uses OS; var O:TO2; P:^TO1;
begin O.Init(4,1); O.Show(2); New(P,Init(2,3)); P^.Show(5); Dispose(P,Done); O.Done end.
