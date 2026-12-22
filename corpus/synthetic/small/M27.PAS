program M27; type P=^Integer; var X:P; begin New(X); X^:=5; Dispose(X) end.
