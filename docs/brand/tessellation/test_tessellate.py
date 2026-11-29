"""Tests for tessellate.py: every pattern verifies and broken patterns fail."""
import unittest

import tessellate as t


class Tessellations(unittest.TestCase):
    def setUp(self):
        self.built = {name: t.build(name) for name in t.PATTERNS}

    def test_every_pattern_verifies(self):
        for name, (d, tiles) in self.built.items():
            with self.subTest(name):
                t.verify(name, d, tiles)

    def test_encoding_round_trips(self):
        for name, (d, tiles) in self.built.items():
            with self.subTest(name):
                data = t.encode(name, d, tiles)
                self.assertEqual(t.encode(*t.decode(data)), data)

    def test_overlap_is_rejected(self):
        for name, (d, tiles) in self.built.items():
            with self.subTest(name):
                fill, poly = tiles[len(tiles) // 2]
                moved = [t.padd(p, t.P(1, 0, 0, 0)) for p in poly]
                with self.assertRaisesRegex(AssertionError, 'overlap'):
                    t.verify(name, d, tiles + [(fill, moved)])

    def test_gap_is_rejected(self):
        for name, (d, tiles) in self.built.items():
            with self.subTest(name):
                k = len(tiles) // 2
                with self.assertRaisesRegex(AssertionError, 'gap'):
                    t.verify(name, d, tiles[:k] + tiles[k + 1:])

    def test_shrunk_tile_leaves_a_gap(self):
        name = 'tumbling-blocks'
        d, tiles = self.built[name]
        fill, poly = tiles[len(tiles) // 2]
        shrunk = poly[:3]  # a triangle in place of a rhombus leaves half of it open
        tiles = tiles[:len(tiles) // 2] + [(fill, shrunk)] + tiles[len(tiles) // 2 + 1:]
        with self.assertRaisesRegex(AssertionError, 'gap'):
            t.verify(name, d, tiles)

    def test_truchet_cells_follow_blake3(self):
        d, tiles = self.built['truchet-spheres']
        fill, poly = tiles[0]
        flipped = ('truchet-1' if fill == 'truchet-0' else 'truchet-0', poly)
        with self.assertRaisesRegex(AssertionError, 'BLAKE3'):
            t.verify('truchet-spheres', d, [flipped] + tiles[1:])

    def test_non_canonical_bytes_are_rejected(self):
        d, tiles = self.built['prism-rows']
        data = t.encode('prism-rows', d, tiles)
        lines = data.split(b'\n')
        for bad in (data + b'\n', data.replace(b'frame 10', b'frame 12'),
                    data.replace(b'name prism-rows', b'name unknown'),
                    b'\n'.join(lines[:4] + lines[4:-1][::-1] + [b''])):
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
