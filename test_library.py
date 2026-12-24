#!/usr/bin/env python3
import os, pathlib, re, socket, ssl, subprocess, sys, tempfile, threading, time

HERE = pathlib.Path(__file__).resolve().parent
seen = []


def answer(connection, port):
    request = b""
    while b"\r\n\r\n" not in request:
        part = connection.recv(4096)
        if not part:
            return
        request += part
    path = request.split(b" ")[1].decode()
    seen.append((path, request.decode()))
    moves = {"/away": f"http://localhost:{port}/echo", "/near": "/echo"}
    if path in moves:
        connection.sendall(f"HTTP/1.1 302 Found\r\nLocation: {moves[path]}\r\nSet-Cookie: s=1\r\nContent-Length: 0\r\n\r\n".encode())
    elif path == "/slow":
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n")
        for _ in range(60):
            connection.sendall(b"x")
            time.sleep(0.2)
    else:
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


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


def serve(handle, context=None):
    listener = socket.create_server(("127.0.0.1", 0), backlog=128)
    port = listener.getsockname()[1]

    def one(connection):
        try:
            with context.wrap_socket(connection, server_side=True) if context else connection as ready:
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
    subprocess.run(["blood", "build", "-o", str(folder / "blood-tls")], check=True, stdout=subprocess.DEVNULL, cwd=HERE)
    subprocess.run(["blood", "build", ".", "--emit", "cdylib", "-o", str(folder / library)], check=True, stdout=subprocess.DEVNULL, cwd=HERE)
    subprocess.run(["rustc", "--edition", "2024", "-O", str(HERE / "examples/host.rs"), "-L", str(folder), "-C", f"link-arg=-Wl,-rpath,{folder}", "-o", str(folder / "host")], check=True)
    trusted, other = certificate(folder, "trusted"), certificate(folder, "other")
    web = serve(answer)
    proxy = serve(tunnel)
    contexts = [ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) for _ in range(3)]
    for context, pair in zip(contexts, (trusted, other, trusted)):
        context.load_cert_chain(*pair[1:])
    contexts[2].maximum_version = ssl.TLSVersion.TLSv1_2
    dripping = serve(drip)
    good, bad, old = (serve(answer, context) for context in contexts)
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
        flags = ["--allow-private"] if private else []
        result = subprocess.run([folder / "host", *flags, *args], capture_output=True, text=True, timeout=30, env={**os.environ, "SSL_CERT_FILE": trusted[0]})
        lines = result.stdout.strip().splitlines()
        last = lines[-1].split(" ", 2)[2] if lines else result.stderr
        is_right = expected(last) if callable(expected) else last.startswith(expected)
        verdict(name, is_right, "" if is_right else (last, seen))

    base = f"http://127.0.0.1:{web}"
    own = ["-H", "Authorization: secret", "-H", "Cookie: mine=1", "-H", "Accept-Language: it"]
    case("plain page", "200", f"{base}/")
    case("trusted certificate", "200", f"https://localhost:{good}/")
    case("trusted certificate, TLS 1.2", "200", f"https://localhost:{old}/")
    case("Safari", "200", "--safari", f"https://localhost:{good}/")
    case("untrusted certificate", "000 certificate is not from a trusted authority", f"https://localhost:{bad}/")
    case("certificate for another name", "000 certificate is for another", f"https://127.0.0.1:{good}/")
    case("own headers", lambda last: last.startswith("200") and all(line in seen[0][1] for line in ("Authorization: secret", "Cookie: mine=1", "Accept-Language: it\r\n")) and seen[0][1].count("Accept-Language") == 1, *own, f"{base}/")
    case("redirect on the same site keeps them", lambda last: last.startswith("200") and "Authorization: secret" in seen[1][1] and "mine=1; s=1" in seen[1][1], *own, f"{base}/near")
    case("redirect to another site drops secrets", lambda last: last.startswith("200") and "secret" not in seen[1][1] and "Cookie" not in seen[1][1], *own, f"{base}/away")
    case("no redirects", lambda last: last.startswith("302") and len(seen) == 1, "--limit", "1", f"{base}/near")
    case("too many redirects", "000 too many redirects", "--limit", "0", f"{base}/near")
    for header in ("X: a\nY: b", "X: a\rY: b", "Host: other", "Content-Length: 5", "nothing", ": x"):
        case(f"refused header {header!r}", lambda last: last.startswith("000") and not seen, "-H", header, f"{base}/")
    case("line break in the address", lambda last: not seen, f"{base}/a\r\nX: y")
    case("private address", lambda last: last == "000 connect: refused by the host: private address" and not seen, f"{base}/", private=False)
    case("private name", lambda last: last == "000 connect: refused by the host: private address" and not seen, f"https://localhost:{good}/", private=False)
    case("time limit", lambda last: last.startswith("000 receive: refused by the host: "), "--total", "2", f"{base}/slow")
    for name, address in (("body", f"{base}/slow"), ("handshake", f"https://localhost:{dripping}/")):
        start = time.monotonic()
        alone = subprocess.run([folder / "blood-tls", "--total", "1", address], capture_output=True, text=True, timeout=30, env={**os.environ, "SSL_CERT_FILE": trusted[0]})
        verdict(f"command line leaves a {name} that drips", alone.returncode == 1 and "receive: TimedOut" in alone.stderr and time.monotonic() - start < 3, alone.stderr.strip())
    case("cancelled while waiting", lambda last: 0 <= took(last, "000 receive: refused by the host: cancelled") < 100000, "--cancel", "300", f"https://localhost:{good}/slow")
    peaks = []
    for count in (100, 1000):
        flags = ["--allow-private", "--cancel", "20"]
        many = subprocess.Popen([folder / "host", *flags, *[f"https://localhost:{good}/slow"] * count], stdout=subprocess.PIPE, text=True, env={**os.environ, "SSL_CERT_FILE": trusted[0]})
        cancelled = many.stdout.read().count(": cancelled after ")
        peaks.append(os.wait4(many.pid, 0)[2].ru_maxrss / (1 if sys.platform == "darwin" else 1 / 1024))
        verdict(f"{cancelled} of {count} cancelled from 24 threads", cancelled == count)
    verdict(f"memory grew by {(peaks[1] - peaks[0]) / 1e6:.1f} MB over 900 more", peaks[1] - peaks[0] < 4e6)
    case("closed port", "000 connect: refused by the host", "https://127.0.0.1:1/")
    case("through a proxy", lambda last: last.startswith("200") and seen[0] == ("proxy", f"localhost:{good}"), "--proxy", f"127.0.0.1:{proxy}", f"https://localhost:{good}/")
    many = subprocess.run([folder / "host", "--allow-private", *[f"https://localhost:{good}/"] * 200], capture_output=True, text=True, env={**os.environ, "SSL_CERT_FILE": trusted[0]})
    count = many.stdout.count("/ 200 ")
    verdict(f"{count} of 200 at once from 24 threads", count == 200)
    print(failures, "failures")
    sys.exit(failures > 0)
