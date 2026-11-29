# Tessellations

Five patterns built from the kit solids. Each one fills its square frame with
no gap and no overlap. A script proves that with exact arithmetic.

| Pattern | Shapes | Picture | Coordinates | BLAKE3 of the coordinates |
|---|---|---|---|---|
| Tumbling blocks | Cubes as three rhombi, in rings of Uno blue | [SVG](tumbling-blocks.svg) | [txt](tumbling-blocks.txt) | `f7729bc5445cac77f73339e23549773e9a43c024f19ee363182d12ef104e8c88` |
| Pyramid field | Triangles split down the middle: red pyramids up, blue pyramids down | [SVG](pyramid-field.svg) | [txt](pyramid-field.txt) | `0d8d628f411e779ec073956c82e11c6cb367635345ce3d45b4c761fc3fface4c` |
| Pythagorean cubes | Bevelled 2 by 2 cubes and 1 by 1 squares | [SVG](pythagorean-cubes.svg) | [txt](pythagorean-cubes.txt) | `f407d6a8c24dfa98ac885b17f420ec9f4dcc4ce7a6ef622b3b008977723d0ec0` |
| Truchet spheres | Quarter discs on a square grid; circles form where four meet | [SVG](truchet-spheres.svg) | [txt](truchet-spheres.txt) | `b4a7f5c03291e598c61e55ce1bd78fb1defc57f89ef45889cd15f8b383246b1d` |
| Prism rows | Rows of squares between rows of triangles (3.3.3.4.4) | [SVG](prism-rows.svg) | [txt](prism-rows.txt) | `b390facf06582ab70e1a267d1ca25e6d1898841481c44f21fa9a7e88dfa49cba` |

![Tumbling blocks](tumbling-blocks.svg)
![Pyramid field](pyramid-field.svg)
![Pythagorean cubes](pythagorean-cubes.svg)
![Truchet spheres](truchet-spheres.svg)
![Prism rows](prism-rows.svg)

The `.txt` and `.svg` files are generated. They are committed so that the
digests can be checked and the pictures used without running Python.

## Verify

```sh
python3 tessellate.py --check
b3sum *.txt
python3 -m unittest test_tessellate
```

`tessellate.py` uses only the Python standard library, BLAKE3 included. It
regenerates every pattern, compares the bytes with the committed files and
proves these facts for each pattern:

1. Each tile is a strictly convex, counterclockwise polygon.
2. No two tile interiors meet. An exact separating-axis test runs on every
   pair of tiles whose bounding boxes touch.
3. Each edge is split at every tile vertex that lies on it. Each piece then
   either borders two tiles, once in each direction, or lies on the edge of
   the patch.
4. No piece on the edge of the patch enters the open frame
   [-5, 5] x [-5, 5].
5. One tile centroid lies strictly inside the frame.

The frame is connected and the patch edge stays out of it, so a frame that
holds one covered point is covered everywhere. With check 2, every point of the
frame lies in exactly one tile, apart from shared edges.

A circle cannot tile the plane. The Truchet pattern makes circles from tiles
that can: each unit square holds a quarter disc of radius 1/2 on two opposite
corners. BLAKE3 of `kit truchet <i> <j>` picks the diagonal of the cell at
(i, j), and the verifier checks every cell against it. A region takes the
color of the parity of the grid corners it holds, so colors agree across each
cell edge and alternate across each arc.

## Format

Each `.txt` file is ASCII. Four header lines give the format, the pattern
name, the number units and the frame half-width in those units. A coordinate
`a,b` stands for (a + b sqrt 3) / s, where s comes from the `units` line. A
tile line names its fill and lists its vertices counterclockwise, starting at
the lowest vertex and then the leftmost. The lines are sorted and unique, and
the file ends with one newline. The reader rejects any other encoding.
