# Tessellations

Five patterns built from the kit solids, in one hue: the Uno blue tones
of the brand shapes. Each one fills its square frame with
no gap and no overlap. A script proves that with exact arithmetic.

| Pattern | Shapes | Picture | Coordinates | BLAKE3 of the coordinates |
|---|---|---|---|---|
| Tumbling blocks | Cubes as three rhombi in light, mid and deep blue | [SVG](tumbling-blocks.svg) | [txt](tumbling-blocks.txt) | `85b60d45bab42ad9c30b3d0807e384dae6de6d58a0155cc141d1b9f2e59a3b2b` |
| Pyramid field | Triangles split down the middle: light pyramids up, deep pyramids down | [SVG](pyramid-field.svg) | [txt](pyramid-field.txt) | `7309d186f517f20fefba5fb5613e19ff1beb1d6cbcc93dc349544b500c573c36` |
| Pythagorean cubes | Bevelled 2 by 2 cubes and pale 1 by 1 squares | [SVG](pythagorean-cubes.svg) | [txt](pythagorean-cubes.txt) | `c6ba3f45869efd23be9d6e950d385668984f931e3122f199244f655baef0636b` |
| Truchet spheres | Quarter discs on a square grid; circles form where four meet | [SVG](truchet-spheres.svg) | [txt](truchet-spheres.txt) | `b4a7f5c03291e598c61e55ce1bd78fb1defc57f89ef45889cd15f8b383246b1d` |
| Prism rows | Rows of squares between rows of triangles (3.3.3.4.4) | [SVG](prism-rows.svg) | [txt](prism-rows.txt) | `427aaae291ce8ebb2dd1b98c09307bf3e60659dfd11d42174517e1933a0a5e74` |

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
