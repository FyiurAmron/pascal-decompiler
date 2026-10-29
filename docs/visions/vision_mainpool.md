# Vision: main-block pooled-literal users

```pascal
{ hypothesized original main-block source }
...
G1270[B00DA].F0000 := '****';
...
G1270[1].F0000 := '0001;1';
...
G0216 := 'miasto.are';
...
```

Deviation: stock TPC pools each literal at the code-segment head
(`mov di, 0000h`); the game names 0xC6DC/0xC6E1/0xC6E8.
