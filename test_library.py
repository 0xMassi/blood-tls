#!/usr/bin/env python3
import errno, itertools, os, pathlib, re, socket, ssl, subprocess, sys, tempfile, threading, time

HERE = pathlib.Path(__file__).resolve().parent
PEAK = "import os, subprocess, sys; print(os.wait4(subprocess.Popen(sys.argv[1:]).pid, 0)[2].ru_maxrss)"
seen = []
opened = []
held = []
ports = itertools.count(int(os.environ.get("FIRST_PORT", 14200)))


def answer(connection, port):
    while answer_one(connection, port):
        pass


def answer_one(connection, port):
    request = b""
    while b"\r\n\r\n" not in request:
        part = connection.recv(65536)
        if not part:
            return False
        request += part
    head, body = request.split(b"\r\n\r\n", 1)
    if b" /early " in head:
        connection.sendall(b"HTTP/1.1 413 Too Large\r\nContent-Length: 2\r\n\r\nno")
        time.sleep(0.2)
        return False
    length = re.search(rb"(?i)\r\ncontent-length: (\d+)", head)
    while length and len(body) < int(length[1]):
        body += connection.recv(65536)
    method, path = head.decode().split(" ")[:2]
    seen.append((path, head.decode() + "\r\n", body))
    away = f"http://localhost:{port}/echo"
    onward = {f"/to/{other}": (302, f"http://localhost:{other}/echo") for other in path.split("/to/")[1:]}
    moves = {**onward, "/away": (302, away), "/away307": (307, away), "/near": (302, "/echo"), **{f"/{status}": (status, "/echo") for status in (301, 302, 303, 307, 308)}}
    if path in moves:
        status, target = moves[path]
        connection.sendall(f"HTTP/1.1 {status} Moved\r\nLocation: {target}\r\nSet-Cookie: s=1\r\nContent-Length: 0\r\n\r\n".encode())
    elif path in ("/deaf", "/polite"):
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        connection.recv(65536)
        if path == "/polite" and isinstance(connection, ssl.SSLSocket):
            connection.unwrap()
    elif path == "/cut":
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx")
    elif path.startswith("/size/"):
        size = int(path[6:])
        connection.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n".encode() + b"x" * size)
    elif path == "/extra":
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n")
    elif method == "HEAD":
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Encoding: br\r\n\r\n")
    elif path == "/pause":
        time.sleep(0.6)
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    elif path == "/slow":
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n")
        for _ in range(60):
            connection.sendall(b"x")
            time.sleep(0.2)
    else:
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    return path not in ("/slow", "/last", "/deaf", "/polite", "/cut")


def frame(kind, flags, stream, body):
    return len(body).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + body


def answer_two(connection, port, refusal=b""):
    data = b""

    def take(count):
        nonlocal data
        while len(data) < count:
            part = connection.recv(65536)
            if not part:
                raise OSError
            data += part
        out, data = data[:count], data[count:]
        return out

    connection.sendall(frame(4, 0, 0, b"\0\x04" + (1000).to_bytes(4, "big")))
    take(24)
    bodies = {}
    while True:
        head = take(9)
        body = take(int.from_bytes(head[:3], "big"))
        kind, flags, stream = head[3], head[4], int.from_bytes(head[5:], "big")
        if kind == 1 and stream > 1 and refusal and [at for at, _ in opened].count(port) == 1:
            connection.sendall(refusal)
            return
        if kind == 1:
            bodies[stream] = b""
            blocks = body
        if kind == 0:
            bodies[stream] += body
            if body and not flags & 1:
                for level in (0, stream):
                    connection.sendall(frame(8, 0, level, len(body).to_bytes(4, "big")))
        if kind in (0, 1) and flags & 1:
            seen.append((stream, blocks, bodies[stream]))
            connection.sendall(frame(1, 5, stream, b"\x88"))


def refuse(kind, stream, body):
    return lambda connection, port: answer_two(connection, port, frame(kind, 0, stream, body))


def refuse_early(connection, _):
    connection.recv(65536)
    room = (30_000_000).to_bytes(4, "big")
    connection.sendall(frame(4, 0, 0, b"\0\x04" + room) + frame(8, 0, 0, room))
    time.sleep(0.2)
    connection.sendall(frame(1, 4, 1, b"\x08\x03413") + frame(0, 1, 1, b"no"))
    time.sleep(0.2)


ROOM = (1 << 30).to_bytes(4, "big")


def fall_silent(heard, said, reads):
    def handle(connection, _):
        data, asked = b"", 0
        mine = []
        heard.append(mine)
        is_first = len(heard) == 1
        connection.sendall(frame(4, 0, 0, b"\0\x04" + ROOM) + frame(8, 0, 0, ROOM))
        while len(data) < 24:
            data += connection.recv(65536)
        data = data[24:]
        while True:
            while len(data) >= 9 and len(data) >= (end := 9 + int.from_bytes(data[:3], "big")):
                kind, flags, stream, body = data[3], data[4], int.from_bytes(data[5:9], "big"), data[9:end]
                data = data[end:]
                mine.append((kind, body))
                asked += kind == 1
                if is_first and asked == 2:
                    if kind == 1:
                        connection.sendall(said)
                        time.sleep(0 if reads else 30)
                elif kind in (0, 1) and flags & 1:
                    connection.sendall(frame(1, 5, stream, b"\x88"))
            part = connection.recv(65536)
            if not part:
                return
            data += part
    return handle


def pour(connection, _):
    connection.recv(65536)
    connection.sendall(frame(4, 0, 0, b""))
    while True:
        connection.sendall(frame(6, 0, 0, b"12345678") * 900)


def sip(connection, _):
    while connection.recv(20000):
        time.sleep(0.05)


def drip_proxy(connection, _):
    while True:
        connection.sendall(b"x")
        time.sleep(0.2)


def copy(source, target):
    try:
        while data := source.recv(65536):
            target.sendall(data)
    except OSError:
        pass


def tunnel(connection, _):
    request = b""
    while not request.endswith(b"\r\n\r\n"):
        request += connection.recv(1)
    host, port = request.split(b" ")[1].decode().rsplit(":", 1)
    seen.append(("proxy", f"{host}:{port}"))
    with socket.create_connection((host, int(port))) as onward:
        connection.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        threading.Thread(target=copy, args=(connection, onward), daemon=True).start()
        copy(onward, connection)


def serve(handle, context=None, is_long=False, log=None):
    log = opened if log is None else log
    for port in ports:
        if subprocess.run([HERE / "free_ports.sh", str(port)]).returncode:
            sys.exit(1)
        try:
            listener = socket.create_server(("127.0.0.1", port), backlog=128)
            if is_long:
                held.append(listener)
                listener = socket.create_server(("::1", port), family=socket.AF_INET6, backlog=128)
            break
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise

    def one(connection):
        try:
            first = connection.recv(1, socket.MSG_PEEK)
            if not first:
                return connection.close()
            is_secure = context and first == b"\x16"
            with context.wrap_socket(connection, server_side=True) if is_secure else connection as ready:
                log.append((port, bool(is_secure) and ready.session_reused))
                handle(ready, port)
        except OSError:
            pass

    def run():
        while True:
            threading.Thread(target=one, args=(listener.accept()[0],), daemon=True).start()

    threading.Thread(target=run, daemon=True).start()
    return port


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def drip(connection, _):
    connection.recv(4096)
    connection.sendall(b"\x16\x03\x03\x01\x00")
    for _ in range(60):
        connection.sendall(b"\x02")
        time.sleep(0.2)


def certificate(folder, name):
    root, root_key, site, site_key = (str(folder / f"{name}-{part}.pem") for part in ("root", "root-key", "site", "site-key"))
    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2"]
    openssl("req", "-x509", *key, "-subj", f"/CN={name}", "-out", root, "-keyout", root_key)
    openssl("req", "-x509", *key, "-subj", "/CN=localhost", "-CA", root, "-CAkey", root_key, "-addext", "subjectAltName=DNS:localhost", "-addext", "basicConstraints=critical,CA:FALSE", "-out", site, "-keyout", site_key)
    return root, site, site_key


with tempfile.TemporaryDirectory() as folder:
    folder = pathlib.Path(folder)
    library = "libblood_tls.dylib" if sys.platform == "darwin" else "libblood_tls.so"
    subprocess.run(["blood", "build", "--lto", "thin", "-o", str(folder / "blood-tls")], check=True, stdout=subprocess.DEVNULL, cwd=HERE)
    subprocess.run(["blood", "build", ".", "--lto", "thin", "--emit", "cdylib", "-o", str(folder / library)], check=True, stdout=subprocess.DEVNULL, cwd=HERE)
    subprocess.run(["rustc", "--edition", "2024", "-O", str(HERE / "examples/host.rs"), "-L", str(folder), "-C", f"link-arg=-Wl,-rpath,{folder}", "-o", str(folder / "host")], check=True)
    trusted, other = certificate(folder, "trusted"), certificate(folder, "other")
    web = serve(answer)
    proxy = serve(tunnel)
    contexts = [ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) for _ in range(5)]
    for context, pair in zip(contexts, (trusted, other, trusted, trusted, trusted)):
        context.load_cert_chain(*pair[1:])
    contexts[2].maximum_version = ssl.TLSVersion.TLSv1_2
    contexts[3].set_alpn_protocols(["h2"])
    contexts[4].maximum_version = ssl.TLSVersion.TLSv1_2
    contexts[4].options |= ssl.OP_NO_TICKET
    for context in (contexts[2], contexts[4]):
        context.options |= ssl.OP_IGNORE_UNEXPECTED_EOF
    two = serve(answer_two, contexts[3])
    dripping = serve(drip)
    good, bad, old = (serve(answer, context) for context in contexts[:3])
    named = serve(answer, contexts[4])
    failures = 0

    def verdict(name, is_right, detail=""):
        global failures
        failures += not is_right
        print("ok      " if is_right else "FAILED  ", name, detail)

    def took(last, expected):
        found = re.fullmatch(re.escape(expected) + r" after (\d+) us", last)
        return int(found[1]) if found else -1

    def case(name, expected, *args, private=True):
        seen.clear()
        opened.clear()
        flags = ["--allow-private"] if private else []
        result = subprocess.run([folder / "host", *flags, *args], capture_output=True, text=True, timeout=30, env={**os.environ, "SSL_CERT_FILE": trusted[0]})
        lines = result.stdout.strip().splitlines()
        last = lines[-1].split(" ", 2)[2] if lines else result.stderr
        is_right = expected(last) if callable(expected) else last.startswith(expected)
        verdict(name, is_right, "" if is_right else (last, opened, seen))

    ok = b"\x88"
    (folder / "upload").write_bytes(bytes(20_000_000))
    quiet = []
    for name, expected, method, said, reads, body in (
        ("GET", 200, "GET", b"", True, []),
        ("POST", 200, "POST", b"", True, ["-d", "a=1"]),
        ("large POST that the server does not even read", 200, "POST", b"", False, ["--file", folder / "upload"]),
        ("GET after the head of its answer", 0, "GET", frame(1, 4, 3, ok), True, []),
        ("POST after the head of its answer", 0, "POST", frame(1, 4, 3, ok), True, ["-d", "a=1"]),
    ):
        heard = []
        address = f"https://localhost:{serve(fall_silent(heard, said, reads), contexts[3], log=[])}/"
        command = [folder / "host", "--allow-private", "--threads", "1", address, "--wait", "12000", "-X", method, *body, address]
        quiet.append((name, expected, heard, subprocess.Popen(command, stdout=subprocess.PIPE, text=True, env={**os.environ, "SSL_CERT_FILE": trusted[0]})))

    base = f"http://127.0.0.1:{web}"
    own = ["-H", "Authorization: secret", "-H", "Cookie: mine=1", "-H", "Accept-Language: it"]
    case("plain page", "200", f"{base}/")
    six = f"http://[::1]:{serve(answer, is_long=True)}/"
    case("IPv6 address", lambda last: last.startswith("200") and f"Host: {six[7:-1]}\r\n" in seen[0][1], six)
    alone = subprocess.run([folder / "blood-tls", six], capture_output=True, text=True, timeout=30, env={**os.environ, "SSL_CERT_FILE": trusted[0]})
    verdict("IPv6 address, command line", alone.stdout.strip().endswith(",200"), alone.stdout + alone.stderr)
    saved = [subprocess.run([folder / "blood-tls", six, target], capture_output=True, text=True, timeout=30, env={**os.environ, "SSL_CERT_FILE": trusted[0]}) for target in ("/dev/null", "/dev/stdout")]
    verdict("body into a device and a pipe", [(one.returncode, one.stdout.partition(",200\n")[2]) for one in saved] == [(0, ""), (0, "ok")], [one.stderr for one in saved])
    case("trusted certificate", "200", f"https://localhost:{good}/")
    case("trusted certificate, TLS 1.2", "200", f"https://localhost:{old}/")
    case("Safari", "200", "--safari", f"https://localhost:{good}/")
    case("untrusted certificate", "000 certificate is not from a trusted authority", f"https://localhost:{bad}/")
    case("certificate for another name", "000 certificate is for another", f"https://127.0.0.1:{good}/")
    case("own headers", lambda last: last.startswith("200") and all(line in seen[0][1] for line in ("Authorization: secret", "Cookie: mine=1", "Accept-Language: it\r\n")) and seen[0][1].count("Accept-Language") == 1, *own, f"{base}/")
    case("redirect on the same site keeps them", lambda last: last.startswith("200") and "Authorization: secret" in seen[1][1] and "mine=1; s=1" in seen[1][1], *own, f"{base}/near")
    case("redirect to another site drops secrets", lambda last: last.startswith("200") and "secret" not in seen[1][1] and "Cookie" not in seen[1][1], *own, f"{base}/away")
    secure = f"https://localhost:{good}"
    case("cookies given for https stay on https", lambda last: last.startswith("200") and all("mine=1" in head for _, head, _ in seen) and len(seen) == 2, *own, f"{secure}/near")
    case("and do not go to http on the same host and port", lambda last: last.startswith("200") and "mine=1" in seen[0][1] and "mine=1" not in seen[1][1], *own, f"{secure}/away")
    case("nor to http on another port", lambda last: last.startswith("200") and "mine=1" in seen[0][1] and "mine=1" not in seen[1][1], *own, f"{secure}/to/{web}")
    case("cookies given for http go to another port", lambda last: last.startswith("200") and "mine=1" in seen[1][1], *own, f"http://localhost:{web}/to/{web}")
    form = ["-X", "POST", "-d", "a=1", "-H", "Content-Type: application/x-www-form-urlencoded", "-H", "Authorization: secret"]

    def sent(at, method, body, *lines):
        return lambda last: last.startswith("200") and len(seen) == at + 1 and seen[at][1].startswith(f"{method} ") and seen[at][2] == body and all(line in seen[at][1] for line in lines)

    names = "Host Connection Content-Length Cache-Control sec-ch-ua sec-ch-ua-mobile sec-ch-ua-platform Upgrade-Insecure-Requests Content-Type User-Agent Origin Accept Sec-Fetch-Site Sec-Fetch-Mode Sec-Fetch-Dest Referer Accept-Encoding Accept-Language".split()
    case("POST in Chrome's order", lambda last: [line.split(": ")[0] for line in seen[0][1].splitlines()[1:]] == names, *form[:-2], "-H", "Referer: https://localhost/", f"https://localhost:{good}/")
    for status in (301, 302, 303):
        case(f"POST becomes GET after {status}", lambda last: sent(1, "GET", b"")(last) and "Content-" not in seen[1][1] and "Origin" not in seen[1][1], *form, f"{base}/{status}")
        case(f"PUT after {status}", sent(1, "GET" if status == 303 else "PUT", b"" if status == 303 else b"a=1"), "-X", "PUT", "-d", "a=1", f"{base}/{status}")
    for status in (307, 308):
        case(f"POST is repeated after {status}", sent(1, "POST", b"a=1", "Content-Length: 3\r\n", "Content-Type: ", "Authorization: ", f"Origin: {base}\r\n"), *form, f"{base}/{status}")
    case("form to another site keeps the body, not the secret", lambda last: sent(1, "POST", b"a=1", "Origin: null\r\n")(last) and "secret" not in seen[1][1], *form, f"{base}/away307")
    case("fetch to another site says where it comes from", sent(1, "POST", b"{}", f"Origin: {base}\r\n"), "-X", "POST", "-d", "{}", "-H", "Content-Type: application/json", f"{base}/away307")
    case("the same site sees the whole Referer", sent(1, "GET", b"", f"Referer: {base}/a?b\r\n"), "-H", f"Referer: {base}/a?b", f"{base}/near")
    case("another site sees only its origin", sent(1, "GET", b"", f"Referer: {base}/\r\n"), "-H", f"Referer: {base}/a?b", f"{base}/away")
    case("a plain site sees no Referer from a secure one", lambda last: sent(1, "GET", b"")(last) and "Referer" not in seen[1][1], "-H", "Referer: https://a.b/", f"{base}/away")
    for status in ("to", "away307"):
        address = f"{base}/away307" if status == "away307" else f"{base}/to/{web}"
        case(f"the caller's own Origin does not leave with /{status}", lambda last: last.startswith("200") and "Origin: https://caller.test" in seen[0][1] and len(seen) == 2 and "caller" not in seen[1][1], *form, "-H", "Origin: https://caller.test", address)
    case("nor on a GET", lambda last: last.startswith("200") and "Origin: https://caller.test" in seen[0][1] and "caller" not in seen[1][1], "-H", "Origin: https://caller.test", f"{base}/away")
    case("PATCH", sent(0, "PATCH", b"x", "Content-Length: 1\r\n"), "-X", "PATCH", "-d", "x", f"{base}/")
    case("DELETE", lambda last: sent(0, "DELETE", b"")(last) and "Content-Length" not in seen[0][1], "-X", "DELETE", f"{base}/")
    case("POST without a body", sent(0, "POST", b"", "Content-Length: 0\r\n"), "-X", "POST", f"{base}/")
    case("HEAD", lambda last: sent(0, "HEAD", b"")(last) and " 0 bytes " in last, "-X", "HEAD", f"{base}/")
    case("HEAD after a redirect", sent(1, "HEAD", b""), "-X", "HEAD", f"{base}/303")
    case("GET with a body", lambda last: last.startswith("000") and not seen, "-d", "x", f"{base}/")
    case("unknown method", lambda last: last.startswith("000") and not seen, "-X", "get", f"{base}/")
    large = os.urandom(300000)
    (folder / "large").write_bytes(large)
    case("large POST over HTTP/1.1", sent(0, "POST", large), "-X", "POST", "--file", folder / "large", f"https://localhost:{good}/")
    case("large POST over HTTP/2 with a small window", lambda last: last.startswith("200") and seen[0][2] == large and b"\x83" in seen[0][1], "-X", "POST", "--file", folder / "large", f"https://localhost:{two}/")
    case("no redirects", lambda last: last.startswith("302") and len(seen) == 1, "--limit", "1", f"{base}/near")
    case("too many redirects", "000 too many redirects", "--limit", "0", f"{base}/near")
    for header in ("X: a\nY: b", "X: a\rY: b", "Host: other", "Content-Length: 5", "nothing", ": x"):
        case(f"refused header {header!r}", lambda last: last.startswith("000") and not seen, "-H", header, f"{base}/")
    case("line break in the address", lambda last: not seen, f"{base}/a\r\nX: y")
    case("private address", lambda last: last == "000 connect: refused by the host: private address" and not seen, f"{base}/", private=False)
    case("private name", lambda last: last == "000 connect: refused by the host: private address" and not seen, f"https://localhost:{good}/", private=False)
    upload = ["-X", "POST", "--file", str(folder / "upload")]
    for scheme, port in (("http", web), ("https", good)):
        case(f"an answer that comes before a large upload ends, {scheme}", lambda last: last.startswith("413"), *upload, f"{scheme}://localhost:{port}/early")
    case("an answer that comes before a large upload ends, HTTP/2", "413 0 headers 2 bytes", *upload, f"https://localhost:{serve(refuse_early, contexts[3])}/")
    pouring = serve(pour, contexts[3])
    for name, *args in (
        ("a server that reads slowly", folder / "host", "--allow-private", *upload, f"http://localhost:{serve(sip)}/"),
        ("a server that never reads", folder / "host", "--allow-private", f"https://localhost:{pouring}/"),
        ("a server that never reads, command line", folder / "blood-tls", f"https://localhost:{pouring}/"),
        ("a proxy that drips", folder / "host", "--allow-private", "--proxy", f"127.0.0.1:{serve(drip_proxy)}", f"{base}/"),
    ):
        start = time.monotonic()
        said = subprocess.run([args[0], "--total", "1", *args[1:]], capture_output=True, text=True, timeout=30, env={**os.environ, "SSL_CERT_FILE": trusted[0]}).stdout
        verdict(f"{name} does not outlast the time limit", "000" in said and time.monotonic() - start < 3, said.strip())
    case("time limit", lambda last: last.startswith("000 receive: refused by the host: "), "--total", "2", f"{base}/slow")
    for name, address in (("body", f"{base}/slow"), ("handshake", f"https://localhost:{dripping}/")):
        start = time.monotonic()
        alone = subprocess.run([folder / "blood-tls", "--total", "1", address], capture_output=True, text=True, timeout=30, env={**os.environ, "SSL_CERT_FILE": trusted[0]})
        verdict(f"command line leaves a {name} that drips", alone.returncode == 1 and "receive: TimedOut" in alone.stderr and time.monotonic() - start < 3, alone.stderr.strip())
    case("cancelled while waiting", lambda last: 0 <= took(last, "000 receive: refused by the host: cancelled") < 100000, "--cancel", "300", f"https://localhost:{good}/slow")
    peaks = []
    for count in (100, 1000):
        flags = ["--allow-private", "--cancel", "20"]
        many = subprocess.run([sys.executable, "-c", PEAK, folder / "host", *flags, *[f"https://localhost:{good}/slow"] * count], stdout=subprocess.PIPE, text=True, env={**os.environ, "SSL_CERT_FILE": trusted[0]}).stdout
        cancelled = many.count(": cancelled after ")
        peaks.append(int(many.split()[-1]) * (1 if sys.platform == "darwin" else 1024))
        verdict(f"{cancelled} of {count} cancelled from 24 threads", cancelled == count)
    verdict(f"memory grew by {(peaks[1] - peaks[0]) / 1e6:.1f} MB over 900 more", peaks[1] - peaks[0] < 4e6)
    page, page_two = f"https://localhost:{good}/", f"https://localhost:{two}/"
    in_turn = ["--threads", "1"]
    fresh, resumed = (good, False), (good, True)

    def used(*connections):
        return lambda last: last.startswith("200") and opened == list(connections)

    case("one connection for three fetches", lambda last: used(fresh)(last) and len(seen) == 3, *in_turn, *[page] * 3)
    case("one connection for three fetches over HTTP/2", lambda last: used((two, False))(last) and [stream for stream, *_ in seen] == [1, 3, 5], *in_turn, *[page_two] * 3)
    case("a kept state longer than the first room for it", used((two, False)), *in_turn, "-H", f"X-Long: {'a' * 3500}", *[page_two] * 3)
    case("one plain connection for POST and GET", lambda last: used((web, False))(last) and [body for *_, body in seen] == [b"a=1", b""], *in_turn, *form, f"{base}/", "-X", "GET", "-d", "", f"{base}/")
    case("none kept when the host does not want it", used(fresh, fresh), *in_turn, "--fresh", *[page] * 2)
    case("an idle connection is closed, its ticket used", used(fresh, resumed, resumed), *in_turn, "--idle", "0", *[page] * 3)
    case("the same over HTTP/2", used((two, False), (two, True)), *in_turn, "--idle", "0", *[page_two] * 2)
    case("TLS 1.2 with a ticket", used((old, False), (old, True), (old, True)), *in_turn, "--idle", "0", *[f"https://localhost:{old}/"] * 3)
    case("TLS 1.2 with a session id", used((named, False), (named, True), (named, True)), *in_turn, "--idle", "0", *[f"https://localhost:{named}/"] * 3)
    for port in (old, named):
        case("TLS 1.2 as Safari, each session id once", used((port, False), (port, True), (port, False)), *in_turn, "--idle", "0", "--safari", *[f"https://localhost:{port}/"] * 3)
    case("TLS 1.2 on one connection", used((old, False)), *in_turn, *[f"https://localhost:{old}/"] * 3)
    case("TLS 1.2 ticket under other authorities", lambda last: last.startswith("000 certificate is not from a trusted authority") and len(seen) == 1, *in_turn, "--idle", "0", f"https://localhost:{old}/", "--roots", other[0], f"https://localhost:{old}/")
    for idle in ("0", "9000"):
        case(f"other authorities share nothing, idle {idle}", lambda last: last.startswith("000 certificate is not from a trusted authority") and len(seen) == 1, *in_turn, "--idle", idle, page, "--roots", other[0], page)
        case(f"another proxy shares nothing, idle {idle}", lambda last: last.startswith("200") and opened[0] == fresh and opened[1:].count(fresh) == 2 and len(opened) == 5, *in_turn, "--idle", idle, page, "--proxy", f"127.0.0.1:{proxy}", page, "--proxy", f"127.0.0.1:{serve(tunnel)}", page)
        case(f"a fetch that wants the public logs shares nothing, idle {idle}", used(fresh, fresh), *in_turn, "--idle", idle, page, "--logs", page)
        case(f"a kept connection to a private address is refused to who may not open one, idle {idle}", lambda last: last == "000 connect: refused by the host: private address" and len(seen) == 1, *in_turn, "--idle", idle, page, "--no-private", page)
        case(f"another browser shares nothing, idle {idle}", used(fresh, fresh, *[resumed] * (idle == "0")), *in_turn, "--idle", idle, page, "--safari", page, "--chrome", page)
        case(f"Safari twice, idle {idle}", used(*[fresh] * (1 + (idle == "0"))), *in_turn, "--idle", idle, "--safari", *[page] * 2)
    for browser, at, address, seconds, hurry, is_new in (
        ("chrome", good, page, 300, 100, False),
        ("chrome", good, page, 300, 1000, True),
        ("chrome", two, page_two, "any", 1000, False),
        ("safari", good, page, 29, 10, False),
        ("safari", good, page, 29, 100, True),
        ("safari", two, page_two, 240, 100, False),
        ("safari", two, page_two, 240, 1000, True),
    ):
        ports_used = [at, web] + [at] * is_new
        case(f"{browser} keeps {'HTTP/2' if at == two else 'HTTP/1.1'} for {seconds} s, used {600 * hurry // 1000} s later", lambda last: last.startswith("200") and [port for port, _ in opened] == ports_used, *in_turn, f"--{browser}", "--hurry", str(hurry), address, f"{base}/pause", address)
    case("POST never sent: a connection closed in silence is replaced first", used(fresh, resumed), *in_turn, f"{page}last", *form, page)
    for method in ("GET", "HEAD", "PUT", "DELETE"):
        case(f"{method} may run twice: sent again when nobody answers", used(fresh, resumed), *in_turn, f"{page}deaf", "-X", method, page)
    for method in ("POST", "PATCH"):
        case(f"{method} may have run: not sent again when nobody answers", lambda last: last.startswith("000 receive: UnexpectedEof") and opened == [fresh], *in_turn, f"{page}deaf", "-X", method, page)
    for scheme, port in (("http", web), ("https", good)):
        polite = f"{scheme}://localhost:{port}/"
        case(f"GET is sent again when the server says goodbye instead, {scheme}", lambda last: last.startswith("200") and len(opened) == 2, *in_turn, f"{polite}polite", polite)
        case(f"POST is not, {scheme}", lambda last: last.startswith("000") and len(opened) == 1, *in_turn, f"{polite}polite", *form, polite)
    for name, kind, stream, body in (("REFUSED_STREAM", 3, 3, (7).to_bytes(4, "big")), ("GOAWAY below it", 7, 0, (1).to_bytes(4, "big") + bytes(4))):
        for method in ("GET", "POST"):
            address = f"https://localhost:{serve(refuse(kind, stream, body), contexts[3])}/"
            case(f"{method} is sent again after {name}", lambda last: last.startswith("200") and len(opened) == 2, *in_turn, address, "-X", method, address)
    for name, kind, stream, body in (("another reset", 3, 3, (2).to_bytes(4, "big")), ("GOAWAY that counts it", 7, 0, (3).to_bytes(4, "big") + bytes(4))):
        address = f"https://localhost:{serve(refuse(kind, stream, body), contexts[3])}/"
        case(f"POST is not sent again after {name}", lambda last: last.startswith("000") and len(opened) == 1, *in_turn, address, "-X", "POST", address)
    case("a GET cut off in its answer is not sent again", lambda last: last.startswith("000") and opened == [fresh], *in_turn, page, f"{page}cut")
    case("a connection with bytes left over is not kept", used(fresh, resumed), *in_turn, f"{page}extra", page)
    for scheme, count in (("Negotiate", 2), ("ntlm", 2), ("Bearer", 1)):
        case(f"a connection signed in with {scheme} serves {3 - count}", lambda last: last.startswith("200") and len(opened) == count, *in_turn, "-H", f"Authorization: {scheme} YQ==", *[page] * 2)
    case("cookies stay with their fetch on a shared connection", lambda last: used((web, False))(last) and ["Cookie: s=1" in head for _, head, _ in seen] == [False, True] * 2, *in_turn, *[f"{base}/near"] * 2)
    case("a redirect to another site and back keeps both", lambda last: last.startswith("200") and len(opened) == 2 and len(seen) == 4, *in_turn, *[f"{base}/away"] * 2)
    sizes = [f"https://localhost:{good}/size/{size}" for size in range(400)]
    for threads, most in ((24, 400), (6, 6)):
        opened.clear()
        many = subprocess.run([folder / "host", "--allow-private", "--threads", str(threads), *sizes], capture_output=True, text=True, timeout=30, env={**os.environ, "SSL_CERT_FILE": trusted[0]})
        own_size = sum(f"{url} {url} 200 1 headers {size} bytes" in many.stdout for size, url in enumerate(sizes))
        verdict(f"{own_size} of 400 got their own answer from {threads} threads over {len(opened)} connections", own_size == 400 and len(opened) <= most)
    case("closed port", "000 connect: refused by the host", "https://127.0.0.1:1/")
    case("through a proxy", lambda last: last.startswith("200") and seen[0] == ("proxy", f"localhost:{good}"), "--proxy", f"127.0.0.1:{proxy}", f"https://localhost:{good}/")
    many = subprocess.run([folder / "host", "--allow-private", *[f"https://localhost:{good}/"] * 200], capture_output=True, text=True, env={**os.environ, "SSL_CERT_FILE": trusted[0]})
    count = many.stdout.count("/ 200 ")
    verdict(f"{count} of 200 at once from 24 threads", count == 200)
    for name, expected, heard, fetch in quiet:
        last = fetch.communicate(timeout=60)[0].strip().splitlines()[-1].split(" ", 2)[2]
        parting = [body for kind, body in heard[0] if kind == 7]
        is_right = last.startswith("200" if expected else "000 the server went silent") and len(heard) == (2 if expected else 1)
        verdict(f"{name} on a connection that went silent is {'sent again' if expected else 'given up'}", is_right and (parting == [b"\0\0\0\0\0\0\0\x01Failed ping."] or "not even" in name), (last, len(heard), parting))
    print(failures, "failures")
    sys.exit(failures > 0)
