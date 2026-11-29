"""Build and verify the kit tessellations.

Each tessellation fills a square frame with no gap and no overlap. Every
coordinate lies in Z[sqrt 3] after one scale factor, so the verifier uses
exact integer arithmetic and no floating-point tolerance.

    python3 tessellate.py          write <name>.txt and <name>.svg for each pattern
    python3 tessellate.py --check  verify the committed files, write nothing

The digest of a pattern is BLAKE3 over the bytes of its .txt file. `b3sum`
gives the same value. This file implements BLAKE3 with the standard library.
"""
from pathlib import Path
import math
import sys

ROOT = Path(__file__).resolve().parent
FRAME = 5  # Each frame is the square [-5, 5] x [-5, 5] in edge units.


# Exact numbers a + b*sqrt(3) with integer a and b, stored as tuples.
def zadd(x, y): return (x[0] + y[0], x[1] + y[1])
def zsub(x, y): return (x[0] - y[0], x[1] - y[1])
def zmul(x, y): return (x[0] * y[0] + 3 * x[1] * y[1], x[0] * y[1] + x[1] * y[0])


def zsign(x):
    a, b = x
    sa, sb = (a > 0) - (a < 0), (b > 0) - (b < 0)
    if sa == sb or sb == 0:
        return sa
    if sa == 0:
        return sb
    d = a * a - 3 * b * b  # opposite signs: compare a^2 with 3 b^2
    return sa if d > 0 else -sa if d < 0 else 0


def zlt(x, y): return zsign(zsub(x, y)) < 0
def zf(x): return x[0] + x[1] * math.sqrt(3)  # pruning and drawing only


def padd(p, q): return (zadd(p[0], q[0]), zadd(p[1], q[1]))
def psub(p, q): return (zsub(p[0], q[0]), zsub(p[1], q[1]))
def cross(p, q): return zsub(zmul(p[0], q[1]), zmul(p[1], q[0]))
def dot(p, q): return zadd(zmul(p[0], q[0]), zmul(p[1], q[1]))
def P(ax, bx, ay, by): return ((ax, bx), (ay, by))
def scale(p, k): return ((p[0][0] * k, p[0][1] * k), (p[1][0] * k, p[1][1] * k))


# Patterns. A generator returns (scale, tiles); a tile is (fill, polygon) and a
# point ((a, b), (c, d)) stands for ((a + b sqrt3) / scale, (c + d sqrt3) / scale).
def lattice(n, u, v):
    for i in range(-n, n + 1):
        for j in range(-n, n + 1):
            yield i, j, padd(scale(u, i), scale(v, j))


def tumbling_blocks():
    """Cubes in true isometric: three rhombi make each hexagon."""
    o = P(0, 0, 0, 0)
    hexa = [P(0, 0, 2, 0), P(0, -1, 1, 0), P(0, -1, -1, 0), P(0, 0, -2, 0), P(0, 1, -1, 0), P(0, 1, 1, 0)]
    tiles = []
    for i, j, c in lattice(8, P(0, 2, 0, 0), P(0, 1, 3, 0)):
        ring = (abs(i) + abs(j) + abs(i + j)) // 2
        tone = 'blue' if ring % 3 == 0 else 'yellow'
        h = [padd(c, p) for p in hexa]
        tiles += [(f'cube-{tone}-top', [padd(c, o), h[5], h[0], h[1]][::-1]),
                  (f'cube-{tone}-left', [padd(c, o), h[3], h[4], h[5]][::-1]),
                  (f'cube-{tone}-right', [padd(c, o), h[1], h[2], h[3]][::-1])]
    return 2, tiles


def pyramid_field():
    """Equilateral triangles split down the middle: red pyramids up, blue down."""
    tiles = []
    # Edge 2: each coordinate below is doubled once more.
    for i, j, o in lattice(7, P(4, 0, 0, 0), P(2, 0, 0, 2)):
        q = lambda ax, ay, by: padd(o, P(2 * ax, 0, 2 * ay, 2 * by))
        tiles += [('pyramid-red-light', [q(0, 0, 0), q(1, 0, 0), q(1, 0, 1)]),
                  ('pyramid-red-dark', [q(1, 0, 0), q(2, 0, 0), q(1, 0, 1)]),
                  ('pyramid-blue-dark', [q(2, 0, 0), q(2, 0, 1), q(1, 0, 1)]),
                  ('pyramid-blue-light', [q(2, 0, 0), q(3, 0, 1), q(2, 0, 1)])]
    return 2, tiles


def pythagorean_cubes():
    """Pythagorean tiling of 2x2 and 1x1 squares; each large square is a bevelled cube."""
    tiles = []
    s = lambda x, y: P(x, 0, y, 0)
    for i, j, o in lattice(8, s(4, 2), s(-2, 4)):
        q = lambda x, y: padd(o, s(x, y))
        a, b, c, d = q(0, 0), q(4, 0), q(4, 4), q(0, 4)  # outer square, side 2
        e, f, g, h = q(1, 1), q(3, 1), q(3, 3), q(1, 3)  # inner square, side 1
        tiles += [('cube-blue-top', [e, f, g, h]), ('cube-blue-face-s', [a, b, f, e]),
                  ('cube-blue-face-e', [b, c, g, f]), ('cube-blue-face-n', [c, d, h, g]),
                  ('cube-blue-face-w', [d, a, e, h]),
                  ('cube-yellow-top', [q(4, 0), q(6, 0), q(6, 2), q(4, 2)])]
    return 2, tiles


def truchet_spheres():
    """Unit squares, each with quarter discs on two opposite corners.

    The diagonal of each cell comes from BLAKE3, so anyone can recompute it.
    """
    tiles = []
    for i in range(-FRAME, FRAME):
        for j in range(-FRAME, FRAME):
            fill = f'truchet-{truchet_bit(i, j)}'
            tiles.append((fill, [P(i, 0, j, 0), P(i + 1, 0, j, 0), P(i + 1, 0, j + 1, 0), P(i, 0, j + 1, 0)]))
    return 1, tiles


def truchet_bit(i, j):
    return int(blake3(f'kit truchet {i} {j}'.encode())[:2], 16) & 1


def prism_rows():
    """Elongated triangular tiling 3.3.3.4.4: rows of squares between rows of triangles."""
    tiles = []
    for k in range(-6, 7):
        y0 = (2 * k, k)  # k * (1 + sqrt3/2), doubled
        y1 = zadd(y0, (2, 0))
        y2 = zadd(y1, (0, 1))
        for m in range(-8, 9):
            x = 2 * m + k  # the rows shift by half an edge per band
            sq = 'cube-blue-top' if (m + k) % 2 else 'cube-blue-left'
            tiles.append((sq, [((x, 0), y0), ((x + 2, 0), y0), ((x + 2, 0), y1), ((x, 0), y1)]))
            tiles.append(('prism-red-light', [((x, 0), y1), ((x + 2, 0), y1), ((x + 1, 0), y2)]))
            tiles.append(('prism-red-dark', [((x + 1, 0), y2), ((x + 2, 0), y1), ((x + 3, 0), y2)]))
    return 2, tiles


PATTERNS = {
    'tumbling-blocks': (tumbling_blocks, 'Cube', 'Isometric cubes, three rhombi each, in rings of Uno blue'),
    'pyramid-field': (pyramid_field, 'Pyramid', 'Triangles split down the middle: red pyramids up, blue pyramids down'),
    'pythagorean-cubes': (pythagorean_cubes, 'Cube', 'Pythagorean tiling of bevelled blue cubes and small yellow squares'),
    'truchet-spheres': (truchet_spheres, 'Sphere', 'Quarter discs on a square grid; BLAKE3 picks each diagonal and circles emerge'),
    'prism-rows': (prism_rows, 'Prism and cube', 'Elongated triangular tiling: rows of blue squares between rows of red triangles'),
}


def frame_poly(f):
    return [P(-f, 0, -f, 0), P(f, 0, -f, 0), P(f, 0, f, 0), P(-f, 0, f, 0)]


def build(name):
    gen = PATTERNS[name][0]
    d, tiles = gen()
    f = FRAME * d
    box = frame_poly(f)
    keep = [(fill, canon_poly(poly)) for fill, poly in tiles if not disjoint(poly, box)]
    return d, keep


# Canonical text form.
def area2(poly):
    s = (0, 0)
    for i in range(len(poly)):
        s = zadd(s, cross(poly[i], poly[(i + 1) % len(poly)]))
    return s


def canon_poly(poly):
    if zsign(area2(poly)) < 0:
        poly = poly[::-1]
    best = 0
    for i in range(1, len(poly)):
        (x, y), (bx, by) = poly[i], poly[best]
        if zlt(y, by) or (y == by and zlt(x, bx)):
            best = i
    return poly[best:] + poly[:best]


def key(p): return f'{p[0][0]},{p[0][1]};{p[1][0]},{p[1][1]}'


def header(name, d):
    return f'kit-tessellation v1\nname {name}\nunits (a+b*sqrt3)/{d}\nframe {FRAME * d}\n'


def encode(name, d, tiles):
    lines = sorted(fill + ' ' + ' '.join(key(p) for p in canon_poly(poly)) for fill, poly in tiles)
    return (header(name, d) + '\n'.join(lines) + '\n').encode()


def parse_int(s):
    if not s or str(int(s)) != s:
        raise ValueError(f'non-canonical integer {s!r}')
    return int(s)


def parse_point(s):
    x, y = s.split(';')
    (a, b), (c, e) = x.split(','), y.split(',')
    return ((parse_int(a), parse_int(b)), (parse_int(c), parse_int(e)))


def decode(data):
    text = data.decode('ascii')
    lines = text.split('\n')
    if len(lines) < 6 or lines[0] != 'kit-tessellation v1' or lines[-1] != '':
        raise ValueError('bad header or trailer')
    name = lines[1].removeprefix('name ')
    if name not in PATTERNS:
        raise ValueError(f'unknown pattern {name!r}')
    units, frame = lines[2], lines[3]
    if not units.startswith('units (a+b*sqrt3)/'):
        raise ValueError('bad units line')
    d = parse_int(units.removeprefix('units (a+b*sqrt3)/'))
    if frame != f'frame {FRAME * d}':
        raise ValueError('bad frame line')
    body = lines[4:-1]
    if body != sorted(body) or len(set(body)) != len(body):
        raise ValueError('lines are not sorted and unique')
    tiles = []
    for line in body:
        fill, *pts = line.split(' ')
        if fill not in FILLS or len(pts) < 3:
            raise ValueError(f'bad tile line {line[:40]!r}')
        tiles.append((fill, [parse_point(p) for p in pts]))
    if encode(name, d, tiles) != data:
        raise ValueError('encoding is not canonical')
    return name, d, tiles


# Exact verification.
def disjoint(p, q):
    """Separating axis test: true when the interiors of convex p and q do not meet.

    A two-point polygon is a segment; then the test says whether the segment
    stays out of the interior of the other polygon.
    """
    for poly in (p, q):
        for i in range(len(poly)):
            e = psub(poly[(i + 1) % len(poly)], poly[i])
            axis = ((-e[1][0], -e[1][1]), e[0])
            a = [dot(v, axis) for v in p]
            b = [dot(v, axis) for v in q]
            if not zlt(min(b, key=zf_key), max(a, key=zf_key)) or not zlt(min(a, key=zf_key), max(b, key=zf_key)):
                return True
    return False


class zf_key:
    """Exact ordering key for min and max."""
    __slots__ = ('v',)
    def __init__(self, v): self.v = v
    def __lt__(self, o): return zlt(self.v, o.v)


def bbox(poly):
    xs, ys = [zf(p[0]) for p in poly], [zf(p[1]) for p in poly]
    return min(xs), max(xs), min(ys), max(ys)


def near(a, b, m=1e-6):
    return not (a[1] < b[0] - m or b[1] < a[0] - m or a[3] < b[2] - m or b[3] < a[2] - m)


def on_segment(p, a, b):
    """True when p lies strictly between a and b on the segment ab."""
    ab, ap = psub(b, a), psub(p, a)
    if cross(ab, ap) != (0, 0):
        return False
    t = dot(ap, ab)
    return zsign(t) > 0 and zlt(t, dot(ab, ab))


def verify(name, d, tiles):
    report = {'tiles': len(tiles)}
    f = FRAME * d
    box = frame_poly(f)

    # 1. Each tile is a strictly convex counterclockwise polygon.
    for fill, poly in tiles:
        n = len(poly)
        for i in range(n):
            a, b = poly[i], poly[(i + 1) % n]
            for k in range(n):
                if k not in (i, (i + 1) % n):
                    assert zsign(cross(psub(b, a), psub(poly[k], a))) > 0, f'{fill}: not strictly convex'

    # 2. No two tile interiors meet.
    boxes = [bbox(p) for _, p in tiles]
    grid = {}
    for t, b in enumerate(boxes):
        for gx in range(math.floor(b[0]), math.floor(b[1]) + 1):
            for gy in range(math.floor(b[2]), math.floor(b[3]) + 1):
                grid.setdefault((gx, gy), []).append(t)
    pairs = set()
    for cell in grid.values():
        for x in range(len(cell)):
            for y in range(x + 1, len(cell)):
                i, j = cell[x], cell[y]
                if (i, j) not in pairs and near(boxes[i], boxes[j]):
                    pairs.add((i, j))
                    assert disjoint(tiles[i][1], tiles[j][1]), f'tiles {i} and {j} overlap'
    report['pairs_tested'] = len(pairs)

    # 3. Split every edge at each tile vertex that lies on it, then match the
    # pieces. An unmatched piece is part of the boundary of the union.
    verts = {}
    for _, poly in tiles:
        for p in poly:
            verts.setdefault((math.floor(zf(p[0])), math.floor(zf(p[1]))), set()).add(p)
    pieces = []
    for _, poly in tiles:
        for i in range(len(poly)):
            a, b = poly[i], poly[(i + 1) % len(poly)]
            bb = bbox([a, b])
            inner = set()
            for gx in range(math.floor(bb[0]), math.floor(bb[1]) + 1):
                for gy in range(math.floor(bb[2]), math.floor(bb[3]) + 1):
                    inner |= {p for p in verts.get((gx, gy), ()) if on_segment(p, a, b)}
            ab = psub(b, a)
            chain = [a] + sorted(inner, key=lambda p: zf_key(dot(psub(p, a), ab))) + [b]
            pieces += [(chain[k], chain[k + 1]) for k in range(len(chain) - 1)]
    directed = set()
    for e in pieces:
        assert e not in directed, 'an edge piece is used twice in one direction'
        directed.add(e)
    boundary = [e for e in directed if (e[1], e[0]) not in directed]
    report['matched_pieces'] = (len(directed) - len(boundary)) // 2

    # 4. No boundary piece enters the open frame.
    for a, b in boundary:
        assert disjoint([a, b], box), 'a gap or the patch edge enters the frame'
    report['boundary_pieces_outside_frame'] = len(boundary)

    # 5. The frame holds a covered point: a tile centroid strictly inside it.
    def inside(poly):
        n = len(poly)
        sx = (sum(p[0][0] for p in poly), sum(p[0][1] for p in poly))
        sy = (sum(p[1][0] for p in poly), sum(p[1][1] for p in poly))
        lim = (n * f, 0)
        return zlt(sx, lim) and zlt((-sx[0], -sx[1]), lim) and zlt(sy, lim) and zlt((-sy[0], -sy[1]), lim)
    assert any(inside(p) for _, p in tiles), 'no tile lies inside the frame'

    # Pattern rules.
    if name == 'truchet-spheres':
        for fill, poly in tiles:
            (i, _), (j, _) = poly[0]
            assert fill == f'truchet-{truchet_bit(i, j)}', f'cell {i},{j} does not match its BLAKE3 bit'
            assert psub(poly[2], poly[0]) == P(1, 0, 1, 0), 'a cell is not a unit square'
        # A region takes the parity of the lattice corners it holds. Across a
        # cell edge each half meets the same corner on both sides, so the
        # colors agree. Across an arc the parities differ. Quarter discs of
        # radius 1/2 on opposite corners stay apart: sqrt2 > 1.
        report['cells_from_blake3'] = len(tiles)
    return report

# BLAKE3, standard library only.
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
CHUNK_START, CHUNK_END, PARENT, ROOT_FLAG = 1, 2, 4, 8
M32 = 0xFFFFFFFF


def _g(s, a, b, c, d, x, y):
    s[a] = (s[a] + s[b] + x) & M32
    s[d] = ((s[d] ^ s[a]) >> 16 | (s[d] ^ s[a]) << 16) & M32
    s[c] = (s[c] + s[d]) & M32
    s[b] = ((s[b] ^ s[c]) >> 12 | (s[b] ^ s[c]) << 20) & M32
    s[a] = (s[a] + s[b] + y) & M32
    s[d] = ((s[d] ^ s[a]) >> 8 | (s[d] ^ s[a]) << 24) & M32
    s[c] = (s[c] + s[d]) & M32
    s[b] = ((s[b] ^ s[c]) >> 7 | (s[b] ^ s[c]) << 25) & M32


def _compress(cv, block, counter, length, flags):
    m = [int.from_bytes(block[4 * i:4 * i + 4], 'little') for i in range(16)]
    s = cv[:] + IV[:4] + [counter & M32, counter >> 32, length, flags]
    for r in range(7):
        _g(s, 0, 4, 8, 12, m[0], m[1]); _g(s, 1, 5, 9, 13, m[2], m[3])
        _g(s, 2, 6, 10, 14, m[4], m[5]); _g(s, 3, 7, 11, 15, m[6], m[7])
        _g(s, 0, 5, 10, 15, m[8], m[9]); _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7, 8, 13, m[12], m[13]); _g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[p] for p in PERM]
    return [s[i] ^ s[i + 8] for i in range(8)]


def _chunk(data, counter):
    """Return (cv, last block, block length, flags) so the root can be finalized."""
    cv = IV[:]
    blocks = [data[i:i + 64] for i in range(0, max(len(data), 1), 64)] or [b'']
    for n, block in enumerate(blocks):
        flags = (CHUNK_START if n == 0 else 0) | (CHUNK_END if n == len(blocks) - 1 else 0)
        if n == len(blocks) - 1:
            return cv, block.ljust(64, b'\0'), len(block), flags, counter
        cv = _compress(cv, block, counter, 64, flags)


def blake3(data):
    chunks = [data[i:i + 1024] for i in range(0, len(data), 1024)] or [b'']
    nodes = [_chunk(c, n) for n, c in enumerate(chunks)]
    # Each node is (cv, block, length, flags, counter) awaiting compression.
    while len(nodes) > 1:
        cvs = [_compress(cv, b, ctr, ln, fl) for cv, b, ln, fl, ctr in nodes]
        # BLAKE3 splits left subtrees at the largest power of two below n.
        def build(lo, hi):
            if hi - lo == 1:
                return cvs[lo]
            mid = lo + (1 << ((hi - lo - 1).bit_length() - 1))
            l, r = build(lo, mid), build(mid, hi)
            return _compress(IV, b''.join(w.to_bytes(4, 'little') for w in l + r), 0, 64, PARENT)
        mid = 1 << ((len(cvs) - 1).bit_length() - 1)
        l, r = build(0, mid), build(mid, len(cvs))
        block = b''.join(w.to_bytes(4, 'little') for w in l + r)
        nodes = [(IV, block, 64, PARENT, 0)]
    cv, block, length, flags, counter = nodes[0]
    out = _compress(cv, block, counter, length, flags | ROOT_FLAG)
    return b''.join(w.to_bytes(4, 'little') for w in out).hex()



# Rendering. Strokes match their fills so antialiasing leaves no seams.
FILLS = {
    'cube-yellow-top': 'rgb(255,237,114)', 'cube-yellow-left': 'rgb(246,213,46)', 'cube-yellow-right': 'rgb(237,188,23)',
    'cube-blue-top': 'rgb(138,203,255)', 'cube-blue-left': 'rgb(49,158,255)', 'cube-blue-right': 'rgb(0,82,192)',
    'cube-blue-face-s': 'rgb(0,82,192)', 'cube-blue-face-e': 'rgb(0,103,237)',
    'cube-blue-face-n': 'rgb(49,158,255)', 'cube-blue-face-w': 'rgb(0,92,214)',
    'pyramid-red-light': 'rgb(255,101,82)', 'pyramid-red-dark': 'rgb(239,60,60)',
    'pyramid-blue-light': 'rgb(49,158,255)', 'pyramid-blue-dark': 'rgb(0,82,192)',
    'prism-red-light': 'rgb(255,101,82)', 'prism-red-dark': 'rgb(239,60,60)',
    'truchet-0': 'rgb(0,103,237)', 'truchet-1': 'rgb(0,103,237)',
}
SPHERE = ('rgb(0,103,237)', 'rgb(138,203,255)')  # by corner parity


def svg(name, d, tiles, digest):
    s = 60 / d  # pixels per scaled unit; one edge is 60 px
    half = FRAME * 60
    xy = lambda p: (zf(p[0]) * s, -zf(p[1]) * s)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{2 * half}" height="{2 * half}" '
           f'viewBox="{-half} {-half} {2 * half} {2 * half}" role="img" aria-labelledby="title desc">'
           f'<title id="title">kit tessellation / {name}</title>'
           f'<desc id="desc">{PATTERNS[name][2]}. BLAKE3 of {name}.txt: {digest}</desc>'
           f'<clipPath id="frame"><rect x="{-half}" y="{-half}" width="{2 * half}" height="{2 * half}"/></clipPath>'
           f'<g clip-path="url(#frame)">']
    light_paths = []
    if name == 'truchet-spheres':
        out.append(f'<rect x="{-half}" y="{-half}" width="{2 * half}" height="{2 * half}" fill="{SPHERE[0]}"/>')
    for fill, poly in tiles:
        pts = [xy(p) for p in poly]
        if fill.startswith('truchet'):
            # Paint the dark color everywhere first, then the light regions.
            (i, _), (j, _) = poly[0]
            ring = [(i, j), (i + 1, j), (i + 1, j + 1), (i, j + 1)]  # counterclockwise
            discs = {ring[0], ring[2]} if fill == 'truchet-0' else {ring[1], ring[3]}
            light = sum(next(iter(discs))) % 2  # the discs take their corners' parity
            px = lambda q: (q[0] * 60, -q[1] * 60)
            mid = lambda u, v: ((u[0] + v[0]) / 2, (u[1] + v[1]) / 2)

            def arc(c, u, v):
                (cx, cy), (ux, uy), (vx, vy) = px(c), px(u), px(v)
                sweep = 1 if (ux - cx) * (vy - cy) - (uy - cy) * (vx - cx) > 0 else 0
                return f'A30,30 0 0 {sweep} {vx:g},{vy:g}'
            if light:
                for k, c in enumerate(ring):
                    if c in discs:
                        u, v = mid(c, ring[(k + 1) % 4]), mid(ring[k - 1], c)
                        light_paths.append(f'M{px(c)[0]:g},{px(c)[1]:g} L{px(u)[0]:g},{px(u)[1]:g} {arc(c, u, v)}Z')
            else:
                d = []
                for k, c in enumerate(ring):
                    if c in discs:
                        u, v = mid(ring[k - 1], c), mid(c, ring[(k + 1) % 4])
                        d.append(f'L{px(u)[0]:g},{px(u)[1]:g} {arc(c, u, v)}')
                    else:
                        d.append(f'L{px(c)[0]:g},{px(c)[1]:g}')
                light_paths.append('M' + ' '.join(d)[1:] + 'Z')
            continue
        c = FILLS[fill]
        path = ' '.join(f'{x:.2f},{y:.2f}' for x, y in pts)
        out.append(f'<path d="M{path}Z" fill="{c}" stroke="{c}" stroke-width=".6" stroke-linejoin="round"/>')
    if light_paths:
        out.append(f'<path d="{" ".join(light_paths)}" fill="{SPHERE[1]}" stroke="{SPHERE[1]}" stroke-width=".6"/>')
    out.append('</g></svg>')
    return '\n'.join(out) + '\n'


def main():
    args = sys.argv[1:]
    if args not in ([], ['--check']):
        sys.exit(__doc__)
    check = args == ['--check']
    assert blake3(b'') == 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'
    for name in PATTERNS:
        d, tiles = build(name)
        data = encode(name, d, tiles)
        txt, pic = ROOT / f'{name}.txt', ROOT / f'{name}.svg'
        if check:
            assert txt.read_bytes() == data, f'{txt.name} differs from the generator output'
        name2, d2, tiles2 = decode(data)
        report = verify(name2, d2, tiles2)
        digest = blake3(data)
        picture = svg(name, d, tiles2, digest)
        if check:
            assert pic.read_text() == picture, f'{pic.name} is stale'
        else:
            txt.write_bytes(data)
            pic.write_text(picture)
        print(f'{name}: ' + ', '.join(f'{k} {v}' for k, v in report.items()))
        print(f'  blake3 {digest}')


if __name__ == '__main__':
    main()
