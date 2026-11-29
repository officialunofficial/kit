"""Tests for tessellate.py: the verifier accepts the tiling and rejects broken ones."""
import unittest

import tessellate as t


class Tessellation(unittest.TestCase):
    def setUp(self):
        self.data = t.encode(t.generate())
        self.tiles, self.circles = t.decode(self.data)

    def test_tiling_verifies(self):
        report = t.verify(self.tiles, self.circles)
        self.assertEqual(report['tiles'], 145)
        self.assertEqual(report['inner_vertices'], 114)

    def test_encoding_round_trips(self):
        self.assertEqual(t.encode(self.tiles), self.data)

    def test_overlap_is_rejected(self):
        kind, poly = self.tiles[0]
        shifted = [(x + t.Q(t.F(1, 2)), y) for x, y in poly]
        with self.assertRaises(AssertionError):
            t.verify(self.tiles + [(kind, shifted)], self.circles)

    def test_gap_is_rejected(self):
        # Removing an inner hexagon leaves a hole, so the boundary has two cycles.
        i = next(i for i, (k, p) in enumerate(self.tiles)
                 if k == 'hexagon' and t.centroid(p) == (t.ZERO, t.ZERO))
        tiles = self.tiles[:i] + self.tiles[i + 1:]
        circles = [c for c in self.circles if c != (t.ZERO, t.ZERO)]
        with self.assertRaises(AssertionError):
            t.verify(tiles, circles)

    def test_irregular_tile_is_rejected(self):
        kind, poly = self.tiles[0]
        poly = [(x * t.Q(2), y * t.Q(2)) for x, y in poly]
        with self.assertRaises(AssertionError):
            t.verify([(kind, poly)] + self.tiles[1:], self.circles)

    def test_missing_circle_is_rejected(self):
        with self.assertRaises(AssertionError):
            t.verify(self.tiles, self.circles[1:])

    def test_non_canonical_bytes_are_rejected(self):
        for bad in (self.data + b'\n', self.data.replace(b'r2=3/4', b'r2=1', 1),
                    self.data.replace(b'edge 1', b'edge 2'), b'\n'.join(self.data.split(b'\n')[::-1])):
            with self.assertRaises(ValueError):
                t.decode(bad)

    def test_blake3_vectors(self):
        # Official test vectors use the input bytes i % 251.
        vectors = {0: 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262',
                   1024: '42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7',
                   1025: 'd00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444',
                   2049: '5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030'}
        for n, digest in vectors.items():
            self.assertEqual(t.blake3(bytes(i % 251 for i in range(n))), digest, n)


if __name__ == '__main__':
    unittest.main()
