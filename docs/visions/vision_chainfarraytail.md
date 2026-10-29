# Vision: frame-array tail chain

```pascal
{ hypothesized PREFIX_04 element assignback }
  L692[L4] := Copy(L332, 1, L3 - 1);
```

A plain Copy chain closing into a scaled frame string-array
element: a copyfn definer into its own temp, then the element
address plus `push ss ; push di`, the element capacity as
maxlen, and the bounded-copy call. The capacity is the
stride minus one, like the frame-array Read rows.

Deviation: array, counter, and local names and number
bases; the Copy index and count; capacities from stride.
