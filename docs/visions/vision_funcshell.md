# Vision: near function shell with value-string parameter

```pascal
function PREFIX_03(A0: string): Boolean;
var
  L280: string[20];
  L282: Word;
begin
  PREFIX_03 := False;
  L280 := Copy(A0, 1, 4);
  ...
  if ... then PREFIX_03 := True;
end;
```

A near Boolean function with a value open-string parameter
copies the parameter into a callee temp below the result
word, sizes its frame for result plus temps plus locals
plus one hidden Copy level, and reloads the result byte
at teardown before `ret N`.

Deviation: function and parameter names; result type
(Boolean/Word); local names, capacities and kinds; Copy
index and count; branch structure.
