# Vision: string-operand frame temps

```pascal
{ hypothesized PREFIX_26 tail }
  G00DC := L0B00;
{ hypothesized PREFIX_03 chain }
  Delete(L102, 1, 1);
  L118 := Copy(L102, 1, 4);
...
```

Frame temps pushed as string-helper operands (a bounded-copy
source, a delete destination, a copy source) are open string
locals; the sites render as plain assignments and copy chains
through the existing assign/chain machinery.

Deviation: local and global names and number bases; capacities
from maxlens; the temp KIND is the claim the probe decides
(link gates arbitrate; rows decline without a declaration).
