# Vision: Str-fed append chain

```pascal
{ hypothesized PREFIX_09 Str-fed chain }
  Str(Integer(W3F82[L80]), L10);
  L60 := K0000[L76] + K002E[L78] + L10 + K005B[L82] + '...';
```

A Str call converts an indexed word-table element into a
frame temp, and an append chain consumes that temp among
table elements and a literal. The value rides a scaled
frame-counter index with a folded displacement; the Str
dest carries its maxlen.

Deviation: table, counter, temp, and local names and number
bases; the Str width and dest maxlen; the chain order and
literal; capacities from maxlens and stride.
