import argparse
import os
import socket
import ssl
import sys
import threading
import time

parser = argparse.ArgumentParser()
parser.add_argument("port", type=int)
parser.add_argument("count", type=int)
parser.add_argument("certificate")
parser.add_argument("key")
parser.add_argument("--curve")
parser.add_argument("--redirect", action="append", default=[])
parser.add_argument("--page")
parser.add_argument("--pages", type=int, default=0)
parser.add_argument("--old", action="store_true")
parser.add_argument("--no-tickets", action="store_true")
parser.add_argument("--silent", action="store_true")
parser.add_argument("--http1", action="store_true")
parser.add_argument("--close", action="store_true")
parser.add_argument("--large", type=int, default=0)
parser.add_argument("--table", type=int)
parser.add_argument("--frame", type=int, default=16384)
parser.add_argument("--pause", type=float, default=0)
arguments = parser.parse_args()

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(arguments.certificate, arguments.key)
context.set_alpn_protocols(["http/1.1"] if arguments.http1 else ["h2", "http/1.1"])
if arguments.old:
    context.maximum_version = ssl.TLSVersion.TLSv1_2
if arguments.no_tickets:
    context.options |= ssl.OP_NO_TICKET
if arguments.curve:
    context.set_ecdh_curve(arguments.curve)
redirects = list(arguments.redirect)
pages = [arguments.page] if arguments.page else []
ROOM = 1 << 20


def text(value):
    return bytes([len(value)]) + value.encode()


def frame(kind, flags, stream, body):
    return len(body).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + body


def redirect(location, stream):
    cookies = ("first=1", "second=two")
    if arguments.http1:
        close = "Connection: close\r\n" if arguments.close else ""
        lines = "".join(f"Set-Cookie: {cookie}\r\n" for cookie in cookies)
        return f"HTTP/1.1 302 Found\r\nLocation: {location}\r\n{lines}{close}Content-Length: 0\r\n\r\n".encode()
    block = b"\x08" + text("302") + b"\x0f\x1f" + text(location)
    for cookie in cookies:
        block += b"\x0f\x28" + text(cookie)
    return frame(1, 4, stream, block)


def page(stream):
    body = (pages.pop() if pages else '<link rel="icon" href="data:,">').encode()
    if arguments.http1:
        return b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    return frame(1, 4, stream, b"\x88\x0f\x10" + text("text/html")) + frame(0, 1, stream, body)


def requests(data):
    if arguments.http1:
        return [1] * data.count(b"\r\n\r\n")
    out, at = [], 24
    while at + 9 <= len(data):
        length = int.from_bytes(data[at:at + 3], "big")
        if data[at + 3] == 1:
            out.append(int.from_bytes(data[at + 5:at + 9], "big"))
        at += 9 + length
    return out


def pings(data):
    out, at = [], 24
    while at + 9 <= len(data):
        length = int.from_bytes(data[at:at + 3], "big")
        if data[at + 3] == 6 and not data[at + 4]:
            out.append(frame(6, 1, 0, data[at + 9:at + 9 + length]))
        at += 9 + length
    return out


def windows(data):
    out, at = {}, 24
    while at + 9 <= len(data):
        length = int.from_bytes(data[at:at + 3], "big")
        body = data[at + 9:at + 9 + length]
        stream = int.from_bytes(data[at + 5:at + 9], "big")
        if data[at + 3] == 8 and len(body) == 4:
            out[stream] = out.get(stream, 0) + int.from_bytes(body, "big")
        if data[at + 3] == 4 and not data[at + 4] & 1:
            for i in range(0, len(body) - 5, 6):
                if body[i:i + 2] == b"\0\x04":
                    out["start"] = int.from_bytes(body[i + 2:i + 6], "big")
        at += 9 + length
    return out


def receive(connection, data, wait):
    connection.settimeout(wait)
    try:
        part = connection.recv(65536)
    except (TimeoutError, ssl.SSLWantReadError):
        return data, True
    return data + part, bool(part)


def large(connection, data):
    connection.sendall(frame(4, 1, 0, b"") + frame(1, 4, 1, b"\x88\x0f\x10" + text("text/html")))
    sent = 0
    start = b'<link rel="icon" href="data:,">'
    while sent < arguments.large:
        allowed = windows(data)
        room = min(65535 + allowed.get(0, 0), allowed.get("start", 65535) + allowed.get(1, 0)) - sent
        size = min(arguments.frame, arguments.large - sent, room)
        if size <= 0:
            data, alive = receive(connection, data, 5)
            if not alive:
                break
            continue
        body = start.ljust(size, b"a") if sent == 0 else b"a" * size
        sent += size
        connection.settimeout(5)
        connection.sendall(frame(0, sent == arguments.large, 1, body))
        data, _ = receive(connection, data, 0.0001)
        time.sleep(arguments.pause)
    return data


def serve(raw):
    global done, shown, deaf
    try:
        connection = context.wrap_socket(raw, server_side=True)
    except (ssl.SSLError, OSError):
        return
    suite = connection.cipher()[0]
    data = b""
    answered = heard = 0
    end = time.time() + 1.5
    try:
        if not arguments.http1:
            table = b"" if arguments.table is None else b"\0\x01" + arguments.table.to_bytes(4, "big")
            if arguments.page:
                table += b"\0\x04" + ROOM.to_bytes(4, "big")
            connection.sendall(frame(4, 0, 0, table))
            if arguments.page:
                connection.sendall(frame(8, 0, 0, ROOM.to_bytes(4, "big")))
        while time.time() < end:
            before = len(data)
            data, alive = receive(connection, data, 0.3)
            quiet = len(data) == before
            if not alive:
                break
            asked = requests(data)
            if arguments.silent and len(asked) > 1 and deaf in (None, connection):
                deaf = connection
                end = time.time() + 15
                continue
            for ping in [] if arguments.http1 else pings(data)[heard:]:
                connection.sendall(ping)
                heard += 1
            if arguments.large and asked and not answered:
                answered = 1
                data = large(connection, data)
                end = time.time() + 1.5
            while arguments.page and answered < len(asked):
                connection.sendall(page(asked[answered]))
                answered += 1
                end = time.time() + 1.5
            while arguments.pages and answered < len(asked):
                connection.sendall(page(asked[answered]))
                answered += 1
                with lock:
                    shown += 1
                    print(shown, file=sys.stderr, flush=True)
            if arguments.pages:
                end = 0 if arguments.close and answered else time.time() + 1
                if shown >= arguments.pages and quiet:
                    break
                continue
            while not arguments.large and answered < len(asked):
                with lock:
                    location = redirects.pop(0) if redirects else None
                if location is None:
                    break
                connection.sendall(redirect(location, asked[answered]))
                answered += 1
                end = time.time() + 1.5
                if arguments.close:
                    end = 0
    except (ssl.SSLError, OSError):
        pass
    with lock:
        if data:
            done += 1
            print(suite, data.hex(), flush=True)
    try:
        connection.unwrap()
    except (ssl.SSLError, OSError):
        pass
    connection.close()
    if shown >= arguments.pages if arguments.pages else done >= arguments.count:
        os._exit(0)


lock = threading.Lock()
shown = 0
deaf = None
server = socket.create_server(("127.0.0.1", arguments.port))
threading.Timer(60 if arguments.pages else 30, os._exit, (1,)).start()
done = 0
while True:
    raw, _ = server.accept()
    if done >= arguments.count:
        raw.close()
        continue
    threading.Thread(target=serve, args=(raw,)).start()
