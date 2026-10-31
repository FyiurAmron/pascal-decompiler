# Vision: var-var string compare operands

```pascal
{ hypothesized P5C57/P5EBF source }
repeat
  ...
until G2E3A = G2F3A;
...
```

Deviation: the guard compiles to `je`-then-`jmp` (far `until`,
like probe U2/U4 in probes/py/strpairrep_probe.py), not the
near single-jump form; the 0x2F3A side renders as a gap until
the var model harvests str_pair_cmp operands (probe SP1 in
probes/py/strpair_probe.py).
