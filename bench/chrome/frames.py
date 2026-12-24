import sys

LENGTHS = bytes.fromhex(
    "0d171c1c1c1c1c1c1c181e1c1c1e1c1c1c1c1c1c1c1c1e1c1c1c1c1c1c1c1c1c060a0a0c0d06080b0a0a080b0806060605050506"
    "06060606060607080f060c0a0d06070707070707070707070707070707070707070707070807080d130d0e060f05060506050606"
    "060507070606060506070605050607070707070f0b0e0d1c14161414161616171617171717171817181816171817171717151617"
    "1617171816151416161717151716161815161717151516151716171714161616171616171a1a1413161716191a1a1a1b1b1a1819"
    "13151a1b1b1a1b1815151a1a1c1b1b1b14181415161515171616191918181a171a1b1a1a1b1b1b1b1b1c1b1b1b1b1b1a1e"
)
STATIC = [line.partition("=")[::2] for line in """:authority=
:method=GET
:method=POST
:path=/
:path=/index.html
:scheme=http
:scheme=https
:status=200
:status=204
:status=206
:status=304
:status=400
:status=404
:status=500
accept-charset=
accept-encoding=gzip, deflate
accept-language=
accept-ranges=
accept=
access-control-allow-origin=
age=
allow=
authorization=
cache-control=
content-disposition=
content-encoding=
content-language=
content-length=
content-location=
content-range=
content-type=
cookie=
date=
etag=
expect=
expires=
from=
host=
if-match=
if-modified-since=
if-none-match=
if-range=
if-unmodified-since=
last-modified=
link=
location=
max-forwards=
proxy-authenticate=
proxy-authorization=
range=
referer=
refresh=
retry-after=
server=
set-cookie=
strict-transport-security=
transfer-encoding=
user-agent=
vary=
via=
www-authenticate=""".split("\n")]
KINDS = "DATA HEADERS PRIORITY RESET SETTINGS PUSH PING GOAWAY WINDOW CONTINUATION".split()


def codes():
    out, code, last = {}, 0, 0
    for length, symbol in sorted((length, symbol) for symbol, length in enumerate(LENGTHS)):
        code <<= length - last
        last = length
        out[f"{code:0{length}b}"] = symbol
        code += 1
    return out


CODES = codes()


class Headers:
    def __init__(self):
        self.table = []

    def number(self, width):
        value = self.data[self.at] & (1 << width) - 1
        self.at += 1
        if value == (1 << width) - 1:
            shift = 0
            while True:
                byte = self.data[self.at]
                self.at += 1
                value += (byte & 127) << shift
                shift += 7
                if byte < 128:
                    break
        return value

    def text(self):
        packed = self.data[self.at] > 127
        length = self.number(7)
        raw = self.data[self.at:self.at + length]
        self.at += length
        if not packed:
            return raw.decode(), "plain"
        out, code = b"", ""
        for bit in "".join(f"{byte:08b}" for byte in raw):
            code += bit
            if code in CODES:
                out += bytes([CODES[code]])
                code = ""
        return out.decode(), "packed"

    def entry(self, index):
        return STATIC[index - 1] if index <= 61 else self.table[index - 62]

    def read(self, data):
        self.data, self.at = data, 0
        out = []
        while self.at < len(data):
            first = data[self.at]
            if first >= 128:
                index = self.number(7)
                out.append(("indexed", *self.entry(index)))
            elif first >= 64 or first < 32:
                index = self.number(6 if first >= 64 else 4)
                name = self.entry(index)[0] if index else self.text()[0]
                value, form = self.text()
                kept = "kept" if first >= 64 else "never" if first >= 16 else "not kept"
                out.append((f"{kept}, {form}", name, value))
                if first >= 64:
                    self.table.insert(0, (name, value))
            else:
                out.append(("table size", str(self.number(5)), ""))
        return out


def frames(data):
    headers, at = Headers(), 24
    while at + 9 <= len(data):
        length = int.from_bytes(data[at:at + 3], "big")
        kind, flags, stream = data[at + 3], data[at + 4], int.from_bytes(data[at + 5:at + 9], "big")
        body = data[at + 9:at + 9 + length]
        at += 9 + length
        name = KINDS[kind] if kind < len(KINDS) else str(kind)
        line = f"{name} stream {stream} flags {flags:02x} length {length}"
        if kind == 1:
            print(line, "priority", body[:5].hex() if flags & 32 else "none")
            for form, key, value in headers.read(body[5:] if flags & 32 else body):
                print(f"  {key}: {value}  [{form}]")
        elif kind == 4:
            print(line, *(f"{int.from_bytes(body[i:i + 2], 'big')}={int.from_bytes(body[i + 2:i + 6], 'big')}" for i in range(0, len(body), 6)))
        elif kind == 8:
            print(line, int.from_bytes(body, "big"))
        else:
            print(line, body[:200])


for path in sys.argv[1:]:
    words = open(path).read().split()
    for suite, data in zip(words[::2], words[1::2]):
        print(f"{path} {suite}")
        data = bytes.fromhex(data)
        frames(data) if data.startswith(b"PRI ") else print(data.decode())
