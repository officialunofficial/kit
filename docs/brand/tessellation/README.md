# Primary-solid tessellation

![Tessellation](tessellation.svg)

The four kit solids tile the plane as the rhombitrihexagonal tiling 3.4.6.4,
seen from above. Every edge has length 1.

| Plan | Solid | Color |
|---|---|---|
| Triangle | Pyramid, with faces meeting above the centroid | Red |
| Square | Cube, with a lit top face | Yellow |
| Hexagon | Cylinder plinth | Green |
| Circle | Sphere, resting in its hexagon | Blue |

A circle cannot tile the plane. Each circle is the incircle of a hexagon:
its center is the hexagon center and its radius is the apothem, sqrt(3)/2.

## Files

| File | Content |
|---|---|
| [tiling.txt](tiling.txt) | Canonical exact coordinates of every tile and circle |
| [tessellation.svg](tessellation.svg) | Rendering of `tiling.txt` |
| [tessellate.py](tessellate.py) | Generator, exact verifier and BLAKE3, standard library only |
| [test_tessellate.py](test_tessellate.py) | Tests that the verifier rejects overlaps, holes and bad bytes |

`tiling.txt` and `tessellation.svg` are generated. They are committed so that
the digest below can be checked without running Python.

## Verify

```sh
python3 tessellate.py --check
b3sum tiling.txt
```

Both print this BLAKE3 digest:

```
6ed77023df20b9cb23476b29dea19069fbc7c3475b0820e36bf1636fdcfb944e
```

The verifier works in Q(sqrt 3) with exact rationals. It uses no
floating-point tolerance. It checks that:

1. Each tile is a regular, counterclockwise triangle, square or hexagon with
   unit edges.
2. No two tile interiors meet. A separating-axis test runs on every pair whose
   bounding boxes touch.
3. Each inner edge belongs to exactly two tiles, in opposite directions. The
   boundary edges form one closed cycle, so the patch has no holes.
4. The tile areas add up to the area that the boundary encloses:
   72 + 42 sqrt(3) for 54 triangles, 72 squares and 19 hexagons.
5. Every vertex off the boundary has the configuration 3.4.6.4, in that cyclic
   order, with angles that sum to 360 degrees.
6. Each hexagon holds exactly one circle, centered on it, with r^2 = 3/4.

Checks 2, 3 and 4 together show that the tiles cover the patch with no gap and
no overlap.

## Format

`tiling.txt` is ASCII. Four header lines name the format, the tiling, the
edge length and the number units. Each coordinate `a,b` stands for
(a + b sqrt 3) / 2. A tile line lists its vertices counterclockwise, starting
at the lowest vertex and then the leftmost. The lines are sorted and unique,
and the file ends with one newline. The reader rejects any other encoding.
