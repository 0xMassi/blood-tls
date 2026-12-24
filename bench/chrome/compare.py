import os
import sys

from show import hellos, show

reference, candidate = sys.argv[1], sys.argv[2]
shuffles = "chrome" in os.path.basename(os.path.normpath(reference))
failed = False
HUFFMAN = dict(zip(".0123456789:acehlost", "010111 00000 00001 00010 011001 011010 011011 011100 011101 011110 011111 1011100 00011 00100 00101 100111 101000 00111 01000 01001".split()))


def packed(authority):
    bits = "".join(HUFFMAN[letter] for letter in authority)
    bits += "1" * (-len(bits) % 8)
    return bytes([128 + len(bits) // 8]) + int(bits, 2).to_bytes(len(bits) // 8, "big")


def requests(folder, name):
    port = dict(line.split() for line in open(f"{folder}/ports"))[name]
    host = "127.0.0.1" if name == "address" else "localhost"
    ours, common = f"{host}:{port}", f"{host}:18450"
    out = open(f"{folder}/{name}.http").read().split()
    for i in range(1, len(out), 2):
        data = bytes.fromhex(out[i])
        out[i] = data.replace(packed(ours), packed(common)).replace(ours.encode(), common.encode())
    return out


def flows(path):
    streams = {}
    for line in open(path):
        number, label, data = line.split()
        streams.setdefault(number, {"client": b"", "server": b""})[label] += bytes.fromhex(data)
    used = [flow["client"] for flow in streams.values() if sum(kind == 23 for kind, _, _ in records(flow["client"])) > 1]
    return used or [max((flow["client"] for flow in streams.values()), key=len)]


def records(stream):
    out, at = [], 0
    while at + 5 <= len(stream):
        length = int.from_bytes(stream[at + 3:at + 5], "big")
        out.append((stream[at], stream[at + 1:at + 3].hex(), length))
        at += 5 + length
    return out


def report(name, what, same):
    global failed
    failed |= not same
    print(f"{name:10} {what:28} {'same' if same else 'DIFFERENT'}")


for name in sorted(file[:-5] for file in os.listdir(reference) if file.endswith(".http")):
    ours, theirs = (requests(folder, name) for folder in (candidate, reference))
    report(name, "request after decryption", ours == theirs and len(ours) >= 2)
    if not os.path.exists(f"{reference}/{name}.wire"):
        continue
    ours, theirs = flows(f"{candidate}/{name}.wire"), flows(f"{reference}/{name}.wire")
    described = [[show(hello, shuffles) for stream in side for hello in hellos(stream)] for side in (ours, theirs)]
    report(name, f"{len(described[1])} hello, {'extensions sorted' if shuffles else 'as sent'}", described[0] == described[1])
    shapes = []
    for side in (ours, theirs):
        shapes.append([])
        for stream in side:
            first = records(stream)[0][2]
            shapes[-1] += [(kind, version, length - first if kind == 22 and length > 100 else length) for kind, version, length in records(stream)]
    report(name, f"{len(shapes[1])} records, sizes and order", shapes[0] == shapes[1])
sys.exit(failed)
