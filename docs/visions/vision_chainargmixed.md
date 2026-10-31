# Vision: mixed chain-arg call

```pascal
{ hypothesized PREFIX_22 P5EBF site }
P5EBF('zarcie:' + G01B0, 'zarcie::' + G01B0, G0142, G0142, Done);
{ hypothesized PREFIX_22 P47F5 site }
P47F5(True, G01B0 + 'zarcie', L92);
```

Each concat argument evaluates into its own frame temp (a
copy opens, a bare append threads), the temp pointer stays
on the stack for the callee, and plain arguments push
inline in declaration order; the call's ret N covers every
argument. The first definer builds the first parameter at
the shallowest temp level (probes M1-M8 in
probes/py/chainargmixed_probe.py reproduce both sites
as-written in 7.0 and 7.01; middle/single/three-part
chains and neighbors keep the shape; an expression into a
var parameter is Error 20). A3 takes the sized G0142 into
an open var slot, which only `{$V-}` compiles (probes
V1-V4 in probes/py/varstrrelax_probe.py; the call bytes
match the open-actual shape exactly).

Deviation: names and literal texts; argument count, order
and kinds (value/var, const/variable); which parameters
the chains build; copy-first versus source-first definers.
