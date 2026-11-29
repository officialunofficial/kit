"""Build and verify the kit primary-solid tessellation.

The tiling is the rhombitrihexagonal tiling 3.4.6.4 with unit edges. Each
triangle is the plan of a pyramid, each square the plan of a cube, and each
hexagon the plan of a cylinder plinth with a sphere resting in it. A circle
cannot tile the plane, so each circle is the incircle of its hexagon.

Every coordinate lies in Q(sqrt 3). The verifier uses exact arithmetic in that
field, so no check depends on a floating-point tolerance.

    python3 tessellate.py          write tiling.txt and tessellation.svg
    python3 tessellate.py --check  verify the committed files, write nothing

The digest is BLAKE3 over the bytes of tiling.txt. `b3sum tiling.txt` gives the
same value. This file implements BLAKE3 with the standard library only.
"""
from fractions import Fraction as F
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
HEADER = 'kit-tessellation v1\ntiling 3.4.6.4\nedge 1\nunits (a+b*sqrt3)/2\n'
RADIUS = 7  # Keep tiles whose centroid lies within this distance of the origin.


# Exact numbers a + b*sqrt(3) with rational a and b.
class Q:
    __slots__ = ('a', 'b')

    def __init__(self, a, b=0):
        self.a, self.b = F(a), F(b)

    def __add__(s, o): return Q(s.a + o.a, s.b + o.b)
    def __sub__(s, o): return Q(s.a - o.a, s.b - o.b)
    def __neg__(s): return Q(-s.a, -s.b)
    def __mul__(s, o): return Q(s.a * o.a + 3 * s.b * o.b, s.a * o.b + s.b * o.a)
    def __eq__(s, o): return s.a == o.a and s.b == o.b
    def __hash__(s): return hash((s.a, s.b))
    def __lt__(s, o): return (s - o).sign() < 0
    def __le__(s, o): return (s - o).sign() <= 0

    def sign(s):
        sa, sb = (s.a > 0) - (s.a < 0), (s.b > 0) - (s.b < 0)
        if sa == sb or sb == 0:
            return sa
        if sa == 0:
            return sb
        # Opposite signs: compare a^2 with 3 b^2.
        d = s.a * s.a - 3 * s.b * s.b
        return sa if d > 0 else -sa if d < 0 else 0

    def half(s): return Q(s.a / 2, s.b / 2)
    def __float__(s): return float(s.a) + float(s.b) * 3 ** 0.5

    def enc(s):
        # Twice the value, as the integer pair "a,b". Every coordinate here
        # has integer halves; encoding fails closed otherwise.
        a, b = 2 * s.a, 2 * s.b
        if a.denominator != 1 or b.denominator != 1:
            raise ValueError('coordinate outside (1/2)Z[sqrt3]')
        return f'{a.numerator},{b.numerator}'


ZERO, ONE, R3 = Q(0), Q(1), Q(0, 1)
HALF, H3 = Q(F(1, 2)), Q(0, F(1, 2))  # 1/2 and sqrt(3)/2


def rot(p, k):
    """Rotate point p by k * 60 degrees about the origin."""
    x, y = p
    for _ in range(k % 6):
        x, y = HALF * x - H3 * y, H3 * x + HALF * y
    return (x, y)


def add(p, q): return (p[0] + q[0], p[1] + q[1])
def sub(p, q): return (p[0] - q[0], p[1] - q[1])
def cross(p, q): return p[0] * q[1] - p[1] * q[0]
def dot(p, q): return p[0] * q[0] + p[1] * q[1]


# Hexagon centers form a triangular lattice with spacing 1 + sqrt3.
A1 = (ONE + R3, ZERO)
A2 = rot(A1, 1)
HEX = [rot((ZERO, -ONE), k) for k in range(6)]  # pointy top, circumradius 1
SQUARE = [(H3, -HALF), (H3 + ONE, -HALF), (H3 + ONE, HALF), (H3, HALF)]
TRI_UP = [(H3, HALF), (ONE + H3, HALF), add(A2, (ZERO, -ONE))]
TRI_DOWN = [(H3, -HALF), (ONE + H3, -HALF), add(sub(A1, A2), (ZERO, ONE))]


def centroid(poly):
    sx, sy = ZERO, ZERO
    for x, y in poly:
        sx, sy = sx + x, sy + y
    inv = Q(F(1, len(poly)))
    return (sx * inv, sy * inv)


def generate(radius=RADIUS):
    r2 = Q(radius * radius)
    tiles = []
    for i in range(-radius, radius + 1):
        for j in range(-radius, radius + 1):
            o = add((A1[0] * Q(i), A1[1] * Q(i)), (A2[0] * Q(j), A2[1] * Q(j)))
            protos = [('hexagon', HEX)]
            protos += [('square', [rot(p, k) for p in SQUARE]) for k in range(3)]
            protos += [('triangle', TRI_UP), ('triangle', TRI_DOWN)]
            for kind, poly in protos:
                poly = [add(o, p) for p in poly]
                c = centroid(poly)
                if dot(c, c) <= r2:
                    tiles.append((kind, poly))
    return tiles


# Canonical text form.
def canon_poly(poly):
    if area2(poly).sign() < 0:
        poly = poly[::-1]
    # Start at the lowest vertex, then the leftmost among the lowest.
    best = 0
    for i in range(1, len(poly)):
        y, x = poly[i][1], poly[i][0]
        by, bx = poly[best][1], poly[best][0]
        if y < by or (y == by and x < bx):
            best = i
    return poly[best:] + poly[:best]


def encode(tiles):
    lines = []
    for kind, poly in tiles:
        poly = canon_poly(poly)
        lines.append(kind + ' ' + ' '.join(f'{x.enc()};{y.enc()}' for x, y in poly))
        if kind == 'hexagon':
            cx, cy = centroid(poly)
            lines.append(f'circle {cx.enc()};{cy.enc()} r2=3/4')
    return (HEADER + '\n'.join(sorted(lines)) + '\n').encode()


def parse_q(text):
    a, b = text.split(',')
    if str(int(a)) != a or str(int(b)) != b:
        raise ValueError(f'non-canonical number {text!r}')
    return Q(F(int(a), 2), F(int(b), 2))


def decode(data):
    text = data.decode('ascii')
    if not text.startswith(HEADER) or not text.endswith('\n'):
        raise ValueError('bad header or trailer')
    body = text[len(HEADER):-1].split('\n')
    if body != sorted(body) or len(set(body)) != len(body):
        raise ValueError('lines are not sorted and unique')
    tiles, circles = [], []
    for line in body:
        kind, *rest = line.split(' ')
        if kind == 'circle':
            if len(rest) != 2 or rest[1] != 'r2=3/4':
                raise ValueError(f'bad circle {line!r}')
            x, y = rest[0].split(';')
            circles.append((parse_q(x), parse_q(y)))
            continue
        sides = {'triangle': 3, 'square': 4, 'hexagon': 6}.get(kind)
        if sides is None or len(rest) != sides:
            raise ValueError(f'bad tile {line!r}')
        poly = [tuple(parse_q(v) for v in p.split(';')) for p in rest]
        tiles.append((kind, poly))
    if encode(tiles) != data:
        raise ValueError('encoding is not canonical')
    return tiles, circles


# Exact verification.
def area2(poly):
    s = ZERO
    for i in range(len(poly)):
        s = s + cross(poly[i], poly[(i + 1) % len(poly)])
    return s


def check_regular(kind, poly):
    """Unit edges and equal positive turns make a convex regular polygon."""
    n = len(poly)
    edges = [sub(poly[(i + 1) % n], poly[i]) for i in range(n)]
    for e in edges:
        assert dot(e, e) == ONE, f'{kind}: edge length is not 1'
    turn = (cross(edges[0], edges[1]), dot(edges[0], edges[1]))
    assert turn[0].sign() > 0, f'{kind}: not counterclockwise'
    for i in range(n):
        e, f = edges[i], edges[(i + 1) % n]
        assert (cross(e, f), dot(e, f)) == turn, f'{kind}: unequal turns'
    # n equal exterior turns of 360/n degrees: cos(360/n) is the dot product.
    expect = {3: Q(F(-1, 2)), 4: ZERO, 6: HALF}[n]
    assert turn[1] == expect, f'{kind}: wrong turn angle'


def disjoint(p, q):
    """Separating axis test: true when the interiors of convex p and q do not meet."""
    for poly in (p, q):
        for i in range(len(poly)):
            e = sub(poly[(i + 1) % len(poly)], poly[i])
            axis = (-e[1], e[0])
            a = [dot(v, axis) for v in p]
            b = [dot(v, axis) for v in q]
            if max(a) <= min(b) or max(b) <= min(a):
                return True
    return False


def verify(tiles, circles):
    report = {}
    tiles = [(k, canon_poly(p)) for k, p in tiles]
    for kind, poly in tiles:
        check_regular(kind, poly)
    report['tiles'] = len(tiles)

    # No two tiles overlap. Bounding boxes prune pairs that cannot meet.
    boxes = [(min(float(x) for x, _ in p), max(float(x) for x, _ in p),
              min(float(y) for _, y in p), max(float(y) for _, y in p)) for _, p in tiles]
    pairs = 0
    for i in range(len(tiles)):
        for j in range(i + 1, len(tiles)):
            a, b = boxes[i], boxes[j]
            # A margin keeps float pruning conservative; the test itself is exact.
            if a[1] < b[0] - 1e-9 or b[1] < a[0] - 1e-9 or a[3] < b[2] - 1e-9 or b[3] < a[2] - 1e-9:
                continue
            pairs += 1
            assert disjoint(tiles[i][1], tiles[j][1]), f'tiles {i} and {j} overlap'
    report['overlap_pairs_tested'] = pairs

    # Edge-to-edge: an inner edge appears once in each direction. A boundary
    # edge appears once. The boundary edges form one closed cycle.
    directed = {}
    for t, (_, poly) in enumerate(tiles):
        for i in range(len(poly)):
            e = (poly[i], poly[(i + 1) % len(poly)])
            assert e not in directed, 'directed edge used twice'
            directed[e] = t
    boundary = [e for e in directed if (e[1], e[0]) not in directed]
    nxt = {}
    for a, b in boundary:
        assert a not in nxt, 'boundary touches itself at a vertex'
        nxt[a] = b
    start = boundary[0][0]
    v, steps = start, 0
    while True:
        v = nxt[v]
        steps += 1
        if v == start:
            break
    assert steps == len(boundary), 'boundary is more than one cycle'
    report['inner_edges'] = (len(directed) - len(boundary)) // 2
    report['boundary_edges'] = len(boundary)

    # The tile areas add up to the area the boundary encloses.
    loop = [start]
    while nxt[loop[-1]] != start:
        loop.append(nxt[loop[-1]])
    tile_area = ZERO
    for _, poly in tiles:
        tile_area = tile_area + area2(poly)
    assert tile_area == area2(loop), 'tile area differs from enclosed area'
    report['area'] = f'{tile_area.a / 2} + {tile_area.b / 2}*sqrt3'

    # Every vertex off the boundary has the configuration 3.4.6.4.
    fans = {}
    for kind, poly in tiles:
        for v in poly:
            fans.setdefault(v, []).append(len(poly))
    on_boundary = set(nxt)
    inner = 0
    for v, sides in fans.items():
        if v in on_boundary:
            continue
        inner += 1
        assert sorted(sides) == [3, 4, 4, 6], f'vertex configuration {sides}'
        assert sum({3: 60, 4: 90, 6: 120}[n] for n in sides) == 360
        # Around the vertex the two squares are not adjacent: walk the fan.
        ring = []
        for kind, poly in tiles:
            if v in poly:
                i = poly.index(v)
                ring.append((poly[(i + 1) % len(poly)], poly[i - 1], len(poly)))
        out = {r[0]: r for r in ring}
        cur, order = ring[0], []
        for _ in ring:
            order.append(cur[2])
            cur = out[cur[1]]
        assert cur == ring[0], 'fan does not close'
        rotations = [order[k:] + order[:k] for k in range(4)]
        assert [3, 4, 6, 4] in rotations, f'vertex order {order}'
    report['inner_vertices'] = inner

    # One circle per hexagon, centered on it, with r^2 = 3/4: the incircle.
    hexes = {centroid(p) for k, p in tiles if k == 'hexagon'}
    assert set(circles) == hexes and len(circles) == len(hexes), 'circles do not match hexagons'
    report['circles'] = len(circles)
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


# Rendering.
COLORS = {'triangle': ('rgb(255,101,82)', 'rgb(239,60,60)'),
          'square': ('rgb(255,237,114)', 'rgb(246,213,46)'),
          'hexagon': ('rgb(121,229,140)', 'rgb(54,215,108)')}
SPHERE = ('rgb(0,103,237)', 'rgb(49,158,255)')


def svg(tiles, digest, radius=RADIUS):
    s = 40  # pixels per unit edge
    span = (radius + 2.2) * s
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{-span:.1f} {-span:.1f} {2 * span:.1f} {2 * span:.1f}" '
           f'role="img" aria-labelledby="title desc"><title id="title">kit primary-solid tessellation</title>'
           f'<desc id="desc">Rhombitrihexagonal tiling 3.4.6.4 of pyramids, cubes and cylinders with spheres. '
           f'BLAKE3 of tiling.txt: {digest}</desc>']
    for kind, poly in sorted(tiles, key=lambda t: t[0]):
        pts = [(float(x) * s, -float(y) * s) for x, y in poly]
        cx = sum(p[0] for p in pts) / len(pts)
        cy = sum(p[1] for p in pts) / len(pts)
        light, dark = COLORS[kind]
        path = ' '.join(f'{x:.3f},{y:.3f}' for x, y in pts)
        out.append(f'<path d="M{path}Z" fill="{dark}" stroke="#fff" stroke-width="1.5" stroke-linejoin="round"/>')
        if kind == 'triangle':
            # Pyramid plan: the faces meet at the apex above the centroid.
            out.append(f'<path d="M{pts[0][0]:.3f},{pts[0][1]:.3f} {pts[1][0]:.3f},{pts[1][1]:.3f} {cx:.3f},{cy:.3f}Z" fill="{light}"/>')
        elif kind == 'square':
            # Cube plan: a lit inset top face.
            inset = ' '.join(f'{cx + (x - cx) * .62:.3f},{cy + (y - cy) * .62:.3f}' for x, y in pts)
            out.append(f'<path d="M{inset}Z" fill="{light}"/>')
        else:
            r = 3 ** 0.5 / 2 * s
            out.append(f'<circle cx="{cx:.3f}" cy="{cy:.3f}" r="{r:.3f}" fill="{SPHERE[0]}"/>')
            out.append(f'<ellipse cx="{cx - r * .18:.3f}" cy="{cy - r * .3:.3f}" rx="{r * .62:.3f}" ry="{r * .42:.3f}" '
                       f'fill="{SPHERE[1]}" transform="rotate(-18 {cx:.3f} {cy:.3f})"/>')
    out.append('</svg>')
    return '\n'.join(out) + '\n'


def main():
    check = sys.argv[1:] == ['--check']
    if sys.argv[1:] not in ([], ['--check']):
        sys.exit(__doc__)
    assert blake3(b'') == 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'
    data = encode(generate())
    if check:
        stored = (ROOT / 'tiling.txt').read_bytes()
        assert stored == data, 'tiling.txt differs from the generator output'
    tiles, circles = decode(data)
    report = verify(tiles, circles)
    digest = blake3(data)
    picture = svg(tiles, digest)
    if check:
        assert (ROOT / 'tessellation.svg').read_text() == picture, 'tessellation.svg is stale'
    else:
        (ROOT / 'tiling.txt').write_bytes(data)
        (ROOT / 'tessellation.svg').write_text(picture)
    for k, v in report.items():
        print(f'{k}: {v}')
    print(f'blake3: {digest}')


if __name__ == '__main__':
    main()
