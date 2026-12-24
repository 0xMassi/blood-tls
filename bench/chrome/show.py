import sys


def grease(value):
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def name(value):
    return "GREASE" if grease(value) else f"{value:04x}"


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, count):
        out = self.data[self.at:self.at + count]
        assert len(out) == count
        self.at += count
        return out

    def number(self, width):
        return int.from_bytes(self.take(width), "big")

    def block(self, width):
        return Reader(self.take(self.number(width)))

    def rest(self):
        return self.data[self.at:]

    def numbers(self, width=2):
        out = []
        while self.at < len(self.data):
            out.append(self.number(width))
        return out


def extension(kind, body):
    reader = Reader(body)
    if grease(kind):
        return f"{len(body)} bytes {body.hex()}"
    if kind == 0:
        names = reader.block(2)
        names.take(1)
        return names.block(2).rest().decode()
    if kind in (10, 13, 0x7550):
        return " ".join(name(v) for v in reader.block(2).numbers())
    if kind == 35:
        return f"{len(body)} bytes"
    if kind == 43:
        return " ".join(name(v) for v in reader.block(1).numbers())
    if kind == 51:
        shares, out = reader.block(2), []
        while shares.at < len(shares.data):
            group = shares.number(2)
            key = shares.block(2).rest()
            out.append(f"{name(group)}:{len(key)}" + (f":{key.hex()}" if grease(group) else ""))
        return " ".join(out)
    if kind == 0xFE0D:
        kind_ = reader.number(1)
        kdf, aead, config = reader.number(2), reader.number(2), reader.number(1)
        enc, payload = reader.block(2).rest(), reader.block(2).rest()
        assert len(payload) in (144, 176, 208, 240), len(payload)
        return f"type {kind_} kdf {kdf} aead {aead} config random enc {len(enc)} payload 144..240"
    if kind == 41:
        tickets, proofs, count = reader.block(2), reader.block(2), 0
        while tickets.at < len(tickets.data):
            tickets.block(2)
            tickets.take(4)
            count += 1
        return f"{count} ticket, proof of {len(proofs.data) - 1} bytes"
    return body.hex()


def show(hello, is_sorted):
    out = []
    record = Reader(hello)
    start = f"record {record.take(3).hex()}"
    message = record.block(2)
    start += f" message {message.number(1)}"
    body = message.block(3)
    start += f" version {body.take(2).hex()} random 32"
    body.take(32)
    out.append(f"{start} session {len(body.block(1).rest())}")
    out.append("ciphers " + " ".join(name(v) for v in body.block(2).numbers()))
    out.append("compression " + body.block(1).rest().hex())
    extensions = body.block(2)
    lines = []
    while extensions.at < len(extensions.data):
        kind = extensions.number(2)
        content = extensions.block(2).rest()
        lines.append(f"  {name(kind)} {extension(kind, content)}")
    middle = sorted(lines[1:-1]) if is_sorted else lines[1:-1]
    return out + [lines[0]] + middle + [lines[-1]]


def hellos(stream):
    out = []
    while len(stream) >= 5 and stream[0] in (20, 22):
        length = 5 + int.from_bytes(stream[3:5], "big")
        if stream[0] == 22 and stream[5] == 1 and length > 105:
            out.append(stream[:length])
        stream = stream[length:]
    return out


if __name__ == "__main__":
    for line in sys.stdin:
        print("\n".join(show(bytes.fromhex(line.strip()), "--sorted" in sys.argv)), end="\n\n")
