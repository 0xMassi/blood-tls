#!/usr/bin/env python3
import collections
import concurrent.futures
import hashlib
import math
import pathlib
import random
import subprocess
import sys
import tempfile
import time

HASHES = {"sha256": 1, "sha384": 2, "sha512": 3}
WORDS = [0, 1, 2, 2**64 - 1, 2**64 - 2, 2**63, 2**63 - 1, 2**32, 2**32 - 1, 2**64 - 2**32, 2**64 - 2**32 + 1]


def hexed(value, size):
    return value.to_bytes(size, "big").hex()


def pattern(r, words):
    kind = r.random()
    if kind < 0.3:
        return r.getrandbits(64 * words)
    if kind < 0.4:
        return (r.choice([0, 2**64 - 1]) * (2 ** (64 * words) - 1) // (2**64 - 1)) ^ r.choice([0, 1 << r.randrange(64 * words)])
    return sum(r.choice(WORDS + [r.getrandbits(64)]) << (64 * i) for i in range(words))


def near(r, modulus, words):
    if r.random() < 0.4:
        return (r.choice([0, modulus, modulus // 2, 2 ** (64 * words) - modulus]) + r.randint(-4, 4)) % modulus
    return pattern(r, words) % modulus


class Curve:
    def __init__(self, name, p, b, n, x, y):
        self.name, self.p, self.b, self.n, self.base = name, p, b, n, (x, y)
        self.size = p.bit_length() // 8

    def double(self, point):
        x, y, z = point
        p = self.p
        if not z or not y:
            return 1, 1, 0
        yy = y * y % p
        s = 4 * x * yy % p
        zz = z * z % p
        m = 3 * (x - zz) * (x + zz) % p
        out = (m * m - 2 * s) % p
        return out, (m * (s - out) - 8 * yy * yy) % p, 2 * y * z % p

    def add(self, left, right):
        if not left[2]:
            return right
        if not right[2]:
            return left
        p = self.p
        (x1, y1, z1), (x2, y2, z2) = left, right
        a, b = z1 * z1 % p, z2 * z2 % p
        u1, u2, s1, s2 = x1 * b % p, x2 * a % p, y1 * z2 * b % p, y2 * z1 * a % p
        if u1 == u2:
            return self.double(left) if s1 == s2 else (1, 1, 0)
        h, r = u2 - u1, s2 - s1
        hh = h * h % p
        hhh = h * hh % p
        v = u1 * hh % p
        x = (r * r - hhh - 2 * v) % p
        return x, (r * (v - x) - s1 * hhh) % p, z1 * z2 * h % p

    def times(self, k, point):
        out, step = (1, 1, 0), (*point, 1)
        for bit in bin(k)[2:]:
            out = self.double(out)
            if bit == "1":
                out = self.add(out, step)
        return out

    def flat(self, point):
        if not point[2]:
            return None
        back = pow(point[2], -1, self.p)
        return point[0] * back * back % self.p, point[1] * back * back * back % self.p

    def of(self, k):
        return self.flat(self.times(k % self.n, self.base))

    def lift(self, x):
        square = (x**3 - 3 * x + self.b) % self.p
        y = pow(square, (self.p + 1) // 4, self.p)
        return (x, y) if y * y % self.p == square else None

    def encoded(self, point):
        return "04" + hexed(point[0], self.size) + hexed(point[1], self.size)

    def scalar(self, r):
        kind = r.random()
        if kind < 0.25:
            return r.randint(0, 80)
        if kind < 0.5:
            return self.n - r.randint(0, 80)
        if kind < 0.6:
            return (1 << r.randrange(8 * self.size)) + r.randint(-1, 1)
        if kind < 0.8:
            return int("".join(r.choice("0178f") for _ in range(2 * self.size)), 16)
        return r.randrange(self.n)


CURVES = [
    Curve(
        "p256", 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    Curve(
        "p384", 2**384 - 2**128 - 2**96 + 2**32 - 1,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F),
]


def field(r):
    curve = r.choice(CURVES)
    name, modulus = r.choice([(curve.name, curve.p), ("n" + curve.name[1:], curve.n)])
    size, words = curve.size, curve.size // 8
    back = pow(2 ** (64 * words), -1, modulus)
    left, right = (near(r, modulus, words) * r.choice([1, back]) % modulus for _ in range(2))
    kind = r.choice(["multiply", "multiply", "square", "square", "add", "subtract", "invert", "zero", "fits"])
    if kind == "fits":
        left = min(2 ** (8 * size) - 1, r.choice([modulus + r.randint(-3, 3), pattern(r, words)]))
        return ["field", name, kind, hexed(left, size), hexed(right, size), "yes" if left < modulus else "no"]
    if kind == "zero":
        right = r.choice([left, right])
        return ["field", name, kind, hexed(left, size), hexed(right, size), "yes" if left == right else "no"]
    if kind != "invert" and r.random() < 0.1:
        left = min(2 ** (8 * size) - 1, modulus + r.getrandbits(r.randrange(8 * size)))
    out = {"multiply": left * right, "square": left * left, "add": left + right, "subtract": left - right}
    out = pow(left, modulus - 2, modulus) if kind == "invert" else out[kind] % modulus
    return ["field", name, kind, hexed(left, size), hexed(right, size), hexed(out, size)]


def modulus(r):
    bits = r.choice([64 * r.randint(1, 40), r.randint(3, 2600), 64 * r.randint(1, 40) + 1, r.choice([2047, 2048, 2049, 3072, 4096, 8192])])
    words = (bits + 63) // 64
    n = pattern(r, words) >> (64 * words - bits) | 1 << (bits - 1) | 1
    if bits > 64 and r.random() < 0.4:
        n = n % 2 ** (bits - 64) | r.choice([2**64 - 1, 2**64 - 2, 2**63, 2**63 + 1]) << (bits - 64) | 1
    back = pow(2 ** (64 * words), -1, n)
    left, right = (near(r, n, words) * r.choice([1, back]) % n for _ in range(2))
    if r.random() < 0.3:
        left = ((n * r.choice([1, 2**64 - 1, r.getrandbits(64)]) >> 64) + r.randint(-2, 2)) % n
    size, power = (bits + 7) // 8, r.choice([1, 2, 3, 5, 17, 65537, r.getrandbits(32) | 1])
    out = hexed(pow(left, power, n) * right % n, size)
    if r.random() < 0.05 and n + r.randrange(8) < 256**size:
        left, out = n + r.randrange(256**size - n), "none"
    return ["modulus", hexed(n, size), hexed(left, size), hexed(right, size), hexed(power, 4), out]


def public(r):
    curve = r.choice(CURVES)
    k = min(2 ** (8 * curve.size) - 1, r.choice([curve.scalar(r), curve.n + r.randint(0, 80), pattern(r, curve.size // 8)]))
    point = curve.of(k)
    return ["public", curve.name, hexed(k, curve.size), curve.encoded(point) if point else "none"]


def shared(r):
    curve = r.choice(CURVES)
    k, kind = curve.scalar(r), r.random()
    point = curve.of(curve.scalar(r)) or curve.base
    if kind < 0.3:
        point = None
        x = r.randrange(2 ** (8 * curve.size) - curve.p) if kind < 0.15 else near(r, curve.p, curve.size // 8)
        while not point:
            point, x = curve.lift(x), (x + 1) % curve.p
    sent = curve.encoded(point)
    answer = curve.flat(curve.times(k % curve.n, point))
    out = hexed(answer[0], curve.size) if answer else "none"
    if kind < 0.15:
        x, y = point
        if r.random() < 0.5 and x + curve.p < 2 ** (8 * curve.size):
            sent, out = curve.encoded((x + curve.p, y)), "none"
    elif kind > 0.8:
        bad = [
            curve.encoded((point[0], (point[1] + 1) % curve.p)), curve.encoded((point[0] ^ 1, point[1])),
            "02" + sent[2 : 2 + 2 * curve.size], sent[:-2], sent + "00", "06" + sent[2:], "00", "-", curve.encoded((0, 0)),
        ]
        sent, out = r.choice(bad), "none"
    return ["shared", curve.name, hexed(k, curve.size), sent, out]


def total(r):
    curve = r.choice(CURVES)
    n, size, kind = curve.n, curve.size, r.random()
    if kind < 0.25:
        shift = r.choice([0, 1])
        x = r.randrange(curve.p - n) + n * shift
        while not (target := curve.lift(x)):
            x = x + 1 if x + 1 < n or n <= x + 1 < curve.p else n * shift
        first, second = curve.scalar(r) % n, curve.scalar(r) % n or 1
        rest = curve.add((*target, 1), curve.times(-first % n, curve.base))
        key = curve.flat(curve.times(pow(second, -1, n), curve.flat(rest)))
        wanted = x - n if shift else r.choice([x, x + curve.p - n])
        return ["sum", curve.name, hexed(first, size), hexed(second, size), curve.encoded(key), hexed(wanted, size), "yes" if wanted % n == x % n else "no"]
    secret = r.choice([r.randint(1, 70), n - r.randint(1, 70), curve.scalar(r) % n or 1, pow(2, r.randrange(8 * size), n), pow(2, -r.randrange(1, 12), n)])
    second = curve.scalar(r) % n
    first = r.choice([curve.scalar(r) % n, second * secret % n, -second * secret % n, (second * secret + r.randint(-3, 3)) % n])
    target = curve.of(first + second * secret)
    wanted = target[0] % n if target else r.choice([0, 1, curve.base[0] % n])
    isright = bool(target)
    if r.random() < 0.2:
        wanted, isright = (wanted + r.randint(1, 5)) % n, False
    return ["sum", curve.name, hexed(first, size), hexed(second, size), curve.encoded(curve.of(secret)), hexed(wanted, size), "yes" if isright else "no"]


def natural(value):
    body = value.to_bytes(value.bit_length() // 8 + 1, "big")
    return b"\x02" + bytes([len(body)]) + body


def ecdsa(r):
    curve = r.choice(CURVES)
    n, size, name = curve.n, curve.size, r.choice(list(HASHES))
    text = r.randbytes(r.randrange(200))
    digest = int.from_bytes(hashlib.new(name, text).digest()[:size], "big")
    spare = 2 ** (8 * size) - n
    x = r.choice([r.randrange(1, spare), n + r.randrange(curve.p - n), curve.of(curve.scalar(r) % n or 1)[0]])
    while not (point := curve.lift(x)):
        x = (x + 1) % curve.p
    left, right = x % n, r.choice([r.randrange(1, spare), curve.scalar(r) % n or 1])
    if not left:
        return ecdsa(r)
    back = pow(left, -1, n)
    key = curve.flat(curve.add(curve.times(right * back % n, point), curve.times(-digest * back % n, curve.base)))
    if not key:
        return ecdsa(r)
    kind, isright = r.random(), True
    if kind < 0.2:
        right = n - right
    elif kind > 0.6:
        changes = [(left, right ^ 1), (left ^ 1, right), (0, right), (left, 0), (n, right), (left, n), (right, left)]
        past = [pair for pair in ((left + n, right), (left, right + n)) if max(pair) < 256**size]
        left, right = r.choice(past or changes)
        isright = False
    pair = natural(left) + natural(right)
    signature = b"\x30" + bytes([len(pair)]) + pair
    return ["ecdsa", curve.name, curve.encoded(key), name, text.hex() or "-", signature.hex(), "yes" if isright else "no"]


PRIME = 2**255 - 19


def ladder(secret, u):
    p = PRIME
    k = int.from_bytes(secret, "little") & ~7 & (2**254 - 1) | 2**254
    x1 = u % 2**255 % p
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for i in reversed(range(255)):
        bit = k >> i & 1
        if swap ^ bit:
            x2, z2, x3, z3 = x3, z3, x2, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % p, b * b % p, d * a % p, c * b % p
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % p, x1 * (da - cb) ** 2 % p
        x2, z2 = aa * bb % p, e * (aa + 121665 * e) % p
    if swap:
        x2, z2 = x3, z3
    return x2 * pow(z2, p - 2, p) % p


def secret25519(r):
    return pattern(r, 4).to_bytes(32, "little") if r.random() < 0.5 else r.randbytes(32)


def x25519(r):
    p = PRIME
    secret = secret25519(r)
    low = [0, 1, p - 1, p, p + 1, 325606250916557431795983626356110631294008115727848805560023387167927233504, 39382357235489614581723060781553021112529911719440698176882885853963445705823]
    u = r.choice([r.getrandbits(256), pattern(r, 4), r.choice(low), r.choice(low) + 2**255 if r.random() < 0.5 else 9, 2**255 - r.randint(1, 30)]) % 2**256
    out = ladder(secret, u)
    return ["x25519", secret.hex(), u.to_bytes(32, "little").hex(), out.to_bytes(32, "little").hex() if out else "none"]


def keys25519(r):
    secrets = [secret25519(r), secret25519(r)]
    return ["keys25519", *(one.hex() for one in secrets), "".join(ladder(one, 9).to_bytes(32, "little").hex() for one in secrets)]


def field25519(r):
    a, b = (min(max(r.randrange(3) * PRIME + r.randint(-40, 40), 0), 2**256 - 1) if r.random() < 0.4 else pattern(r, 4) for _ in range(2))
    name, found = r.choice([
        ("multiply", a * b), ("square", a * a), ("add", a + b), ("subtract", a - b), ("scaled", 121665 * a + b), ("canonical", a), ("invert", pow(a, PRIME - 2, PRIME))])
    return ["field25519", name, *(one.to_bytes(32, "little").hex() for one in (a, b, found % PRIME))]


Q = 3329
ZETAS = [pow(17, int(f"{i:07b}"[::-1], 2), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * int(f"{i:07b}"[::-1], 2) + 1, Q) for i in range(128)]


def forward(f):
    f, i, length = list(f), 1, 128
    while length > 1:
        for start in range(0, 256, 2 * length):
            zeta, i = ZETAS[i], i + 1
            for j in range(start, start + length):
                turned = zeta * f[j + length] % Q
                f[j + length], f[j] = (f[j] - turned) % Q, (f[j] + turned) % Q
        length //= 2
    return f


def backward(f):
    f, i, length = list(f), 127, 2
    while length < 256:
        for start in range(0, 256, 2 * length):
            zeta, i = ZETAS[i], i - 1
            for j in range(start, start + length):
                first = f[j]
                f[j], f[j + length] = (first + f[j + length]) % Q, zeta * (f[j + length] - first) % Q
        length *= 2
    return [one * 3303 % Q for one in f]


def dot(left, right):
    out = [0] * 256
    for f, g in zip(left, right):
        for i in range(128):
            a, b, c, d = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
            out[2 * i] += a * c + b * d % Q * GAMMAS[i]
            out[2 * i + 1] += a * d + b * c
    return [one % Q for one in out]


def uniform(seed):
    data, out = hashlib.shake_128(seed).digest(1600), []
    for a, b, c in zip(data[::3], data[1::3], data[2::3]):
        out += [one for one in (a + (b & 15) * 256, b // 16 + c * 16) if one < Q]
    return out[:256]


def noise(seed, count):
    bits = int.from_bytes(hashlib.shake_256(seed + bytes([count])).digest(128), "little")
    out = []
    for _ in range(256):
        out.append(((bits & 1) + (bits >> 1 & 1) - (bits >> 2 & 1) - (bits >> 3 & 1)) % Q)
        bits >>= 4
    return out


def pack(poly, bits):
    return sum(one << (bits * i) for i, one in enumerate(poly)).to_bytes(32 * bits, "little")


def squeeze(poly, bits):
    return [((one << bits) + Q // 2) // Q % 2**bits for one in poly]


def added(*polys):
    return [sum(ones) % Q for ones in zip(*polys)]


def mlkem(r):
    seed, reject = r.randbytes(32), r.randbytes(32)
    grown = hashlib.sha3_512(seed + b"\x03").digest()
    rho, sigma = grown[:32], grown[32:]
    a = [[uniform(rho + bytes([j, i])) for j in range(3)] for i in range(3)]
    s = [forward(noise(sigma, i)) for i in range(3)]
    t = [added(dot(a[i], s), forward(noise(sigma, 3 + i))) for i in range(3)]
    key = b"".join(pack(one, 12) for one in t) + rho
    start = ["mlkem", seed.hex(), reject.hex()]
    yield [*start, "public", key.hex()]

    def seal(text, coins):
        y = [forward(noise(coins, i)) for i in range(3)]
        out = b""
        for i in range(3):
            out += pack(squeeze(added(backward(dot([a[j][i] for j in range(3)], y)), noise(coins, 3 + i)), 10), 10)
        bits = [(text[i // 8] >> i % 8 & 1) * 1665 for i in range(256)]
        return out + pack(squeeze(added(backward(dot(t, y)), noise(coins, 6), bits), 4), 4)

    for text in (bytes(32), b"\xff" * 32, *(r.randbytes(32) for _ in range(4))):
        made = hashlib.sha3_512(text + hashlib.sha3_256(key).digest()).digest()
        good = seal(text, made[32:])
        yield [*start, good.hex(), made[:32].hex()]
    forged = [seal(text, r.randbytes(32)), bytes(1088), b"\xff" * 1088, r.randbytes(1088), good[:960] + r.randbytes(128), r.randbytes(960) + good[960:]]
    for _ in range(12):
        at = r.randrange(8704)
        forged.append((int.from_bytes(good, "little") ^ 1 << at).to_bytes(1088, "little"))
    for one in forged:
        yield [*start, one.hex(), hashlib.shake_256(reject + one).digest(32).hex()]
    yield [*start, good[:-1].hex(), "none"]
    yield [*start, (good + b"\0").hex(), "none"]


def isprime(n):
    if any(n % small == 0 for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)):
        return False
    return all(pow(base, n - 1, n) == 1 for base in (2, 3)) and all(strong(n, base) for base in (5, 7, 11, 13, 17, 19, 23, 29))


def strong(n, base):
    d, turns = n - 1, 0
    while d % 2 == 0:
        d, turns = d // 2, turns + 1
    x = pow(base, d, n)
    if x in (1, n - 1):
        return True
    for _ in range(turns - 1):
        x = x * x % n
        if x == n - 1:
            return True
    return False


def rsakey(r, bits, e):
    primes, product = [], 1

    def fits(p):
        return p not in primes and math.gcd(e, p - 1) == 1 and isprime(p)

    while bits - product.bit_length() > 340:
        p = r.getrandbits(128) | 1 << 127 | 1
        if fits(p):
            primes.append(p)
            product *= p
    top = r.choice([2**128 - 1, 2**127, 2**127 + 2**63, r.getrandbits(128) | 1 << 127]) << (bits - 128)
    low = r.choice([1, 2**128 - 1, 2**64 - 1, 2**64 + 1, 2**127 + 1, r.getrandbits(128) | 1])
    low = low * pow(product, -1, 2**128) % 2**128
    p = (top // product >> 128 << 128) + low + (1 << 128)
    while True:
        if fits(p):
            n = p * product
            if n.bit_length() == bits:
                break
            return rsakey(r, bits, e)
        p += (1 << 128) * r.choice([1, -1, 2, 3])
    primes.append(p)
    parts = []
    for p in primes:
        rest = n // p
        parts.append((p, pow(e, -1, p - 1), rest * pow(rest, -1, p)))
    return n, lambda value: sum(pow(value, d, p) * whole for p, d, whole in parts) % n


def mask(name, seed, size):
    out = b"".join(hashlib.new(name, seed + i.to_bytes(4, "big")).digest() for i in range(size // 32 + 1))
    return out[:size]


def rsa(r):
    e = r.choice([3, 5, 17, 257, 65537, 65537, 2**31 + 11, 2**32 - 1])
    bits = r.choice([2048, 2049, 2050, 2055, 2056, 2057, 2111, 2112, 2113, 3072, 4095, 4096, 4097, r.randint(2048, 3000), r.randint(2048, 3000), r.randint(3000, 8192), 8185, 8191, 8192])
    n, sign = rsakey(r, bits, e)
    size = (bits + 7) // 8
    key = [hexed(n, size), hexed(e, 4)]
    for name, number in HASHES.items():
        text = r.randbytes(r.randrange(100))
        digest = hashlib.new(name, text).digest()
        count = len(digest)
        head = bytes([0x30, 17 + count, 0x30, 13, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, number, 5, 0, 4, count])
        short = bytes([0x30, 15 + count, 0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, number, 4, count])
        fill = size - 3 - len(head) - count
        good = b"\0\1" + b"\xff" * fill + b"\0" + head + digest
        tests = [("pkcs1", good, True)] + [("pkcs1", one, False) for one in (
            b"\0\2" + good[2:], b"\0\1" + b"\xff" * 8 + b"\0" + head + digest + bytes(fill - 8), good[:-1] + bytes([good[-1] ^ 1]),
            b"\0\1" + b"\xff" * (fill + 2) + b"\0" + short + digest, good[:20] + b"\xfe" + good[21:], b"\0\1" + b"\xff" * (fill - 1) + b"\0\0" + head + digest)]
        spare, long = -(bits - 1) % 8, (bits + 6) // 8

        def pss(salt, start=b"\1", end=b"\xbc", high=0, flip=0):
            seed = hashlib.new(name, bytes(8) + digest + salt).digest()
            block = bytes(long - count - 2 - len(salt)) + start + salt
            block = bytes(x ^ y for x, y in zip(block, mask(name, seed, len(block))))
            block = bytes([block[0] & 255 >> spare | high]) + block[1:]
            seed = bytes([seed[0] ^ flip]) + seed[1:]
            return int.from_bytes(block + seed + end, "big")

        salt = r.randbytes(count)
        tests += [("pss", one, isright) for one, isright in (
            (pss(salt), True), (pss(salt[:-1]), False), (pss(salt + b"a"), False), (pss(b""), False), (pss(salt, start=b"\2"), False),
            (pss(salt, end=b"\xbd"), False), (pss(salt, flip=1), False), (pss(salt, high=128 >> (spare - 1) if spare else 0), not spare))]
        for scheme, block, isright in tests:
            value = block if isinstance(block, int) else int.from_bytes(block, "big")
            if value >= n:
                continue
            made = sign(value)
            row = ["rsa", scheme, *key, name, text.hex() or "-"]
            yield [*row, hexed(made, size), "yes" if isright else "no"]
            if isright:
                yield [*row, hexed(made ^ 1 << r.randrange(bits - 1), size), "no"]
                yield [*row, "00" + hexed(made, size), "no"]
                yield [*row, hexed(0, size), "no"]
                yield [*row, hexed(n - 1, size), "no"]
                if made + n < 256**size:
                    yield [*row, hexed(made + n, size), "no"]
    odd = r.choice([(n >> (bits - 2047) | 1, e), (2**8192 + n, e), (n - 1, e), (n, 1), (n, e - 1), (n, 0)])
    yield ["rsa", "pss", hexed(odd[0], (odd[0].bit_length() + 7) // 8), hexed(odd[1], 4), "sha256", "-", hexed(5, size), "none"]


KINDS = [(field, 3000), (modulus, 600), (public, 20), (shared, 30), (total, 60), (ecdsa, 15), (x25519, 15), (keys25519, 10), (field25519, 1500), (mlkem, 2), (rsa, 1)]


def judge(runner, path, lines):
    path.write_text("\n".join(lines) + "\n")
    done = subprocess.run([runner, path], capture_output=True, text=True)
    if done.returncode in (0, 1) and not done.stderr:
        return done.stdout.splitlines()
    if len(lines) == 1:
        return [lines[0], "  CRASH " + done.stderr.strip()[:300]]
    half = len(lines) // 2
    return judge(runner, path, lines[:half]) or judge(runner, path, lines[half:]) or ["  CRASH only together"]


def work(job):
    runner, folder, seed, until = job
    counts, wrong, turn = collections.Counter(), [], 0
    while (turn == 0 or time.time() < until) and len(wrong) < 10:
        lines = []
        for make, times in KINDS:
            for i in range(times):
                made = make(random.Random(f"{seed}/{turn}/{make.__name__}/{i}"))
                made = [made] if isinstance(made, list) else list(made)
                counts[made[0][0]] += len(made)
                lines += [" ".join(one) for one in made]
        wrong += judge(runner, pathlib.Path(folder) / f"{seed}.txt", lines)
        turn += 1
    return counts, wrong


def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 40
    first = int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(10**9)
    desks = int(sys.argv[3]) if len(sys.argv) > 3 else 6
    here = pathlib.Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as folder:
        runner = f"{folder}/runner"
        subprocess.run(["blood", "build", "blood_tls.arithmetic.main", "--lto", "thin", "-o", runner], cwd=here, check=True, stdout=sys.stderr)
        until = time.time() + seconds
        with concurrent.futures.ProcessPoolExecutor(desks) as pool:
            results = list(pool.map(work, [(runner, folder, first + i, until) for i in range(desks)]))
    counts, wrong = collections.Counter(), []
    for counted, found in results:
        counts += counted
        wrong += found
    print(f"seed {first}: " + ", ".join(f"{name} {count:,}" for name, count in counts.items()) + f": {sum(counts.values()):,} cases")
    for line in wrong[:20]:
        print(line[:700])
    print("all agree" if not wrong else "DISAGREE")
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
