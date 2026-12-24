#!/usr/bin/env python3
import concurrent.futures
import itertools
import os
import pathlib
import re
import subprocess
import sys
import tempfile

NEW = {"AES-128": "TLS_AES_128_GCM_SHA256", "AES-256": "TLS_AES_256_GCM_SHA384", "ChaCha20": "TLS_CHACHA20_POLY1305_SHA256"}
OLD = {"AES-128": "ECDHE-ECDSA-AES128-GCM-SHA256", "AES-256": "ECDHE-ECDSA-AES256-GCM-SHA384", "ChaCha20": "ECDHE-ECDSA-CHACHA20-POLY1305"}
CA = ["-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign"]
SITE = "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n"
PAGE = b"hello"


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def plays(can_pack):
    for browser, cipher, retry, asks, packed in itertools.product(("chrome", "safari"), NEW, (0, 1), (0, 1), (0, 1)):
        if packed and (browser == "chrome" or not can_pack):
            continue
        way = "retry " * retry
        full = way + "asks " * asks + "packed " * packed + "full"
        flags = ["-tls1_3", "-ciphersuites", NEW[cipher], "-groups", "P-384" if retry else "X25519"]
        yield browser, f"TLS 1.3, {cipher}", [full, way + "resumed" if browser == "chrome" else full], flags + ["-verify", "1"] * asks + ["-cert_comp"] * packed
    for browser, cipher, ticket, asks, bound, stapled in itertools.product(("chrome", "safari"), OLD, (0, 1), (0, 1), (0, 1), (0, 1)):
        full = "asks " * asks + "stapled " * stapled + "full"
        title = f"TLS 1.2, {cipher}, {'ticket' if ticket else 'session id'}{'' if bound else ', not bound'}"
        flags = ["-tls1_2", "-cipher", OLD[cipher]] + ["-verify", "1"] * asks
        yield browser, title, [full, "resumed" if bound else full], flags + ["-no_ticket"] * (not ticket) + ["-no_ems"] * (not bound) + ["-status_file", "site.ocsp"] * stapled


def heard(log):
    flights = []
    for name in re.findall(r"(?:<<<|>>>) TLS 1\.\d, Handshake \[length \w+\], (\w+)", log):
        if name == "ClientHello" and (not flights or "Finished" in flights[-1]):
            flights.append([])
        flights[-1].append(name)
    return [
        "retry " * (flight.count("ClientHello") - 1)
        + "asks " * ("CertificateRequest" in flight)
        + "packed " * ("CompressedCertificate" in flight)
        + "stapled " * ("CertificateStatus" in flight)
        + ("full" if {"CertificateVerify", "ServerKeyExchange"} & set(flight) else "resumed")
        for flight in flights
    ]


def play(client, folder, port, browser, title, expected, flags):
    log, page = folder / f"{port}.log", folder / f"{port}.page"
    command = ["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-HTTP", "-key", "site.key", "-cert", "site.pem", "-msg", "-msgfile", log, *flags]
    server = subprocess.Popen(command, cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        said = b""
        while b"ACCEPT" not in said:
            said = server.stdout.readline()
            if not said:
                return f"{browser}, {title}, {expected[0]}", "the server did not start"
        options = ["--safari"] if browser == "safari" else []
        result = subprocess.run([client, *options, f"https://localhost:{port}/one", page], capture_output=True, text=True, timeout=30, env={**os.environ, "SSL_CERT_FILE": folder / "ca.pem"})
    finally:
        server.kill()
        server.wait()
    seen = heard(log.read_text())
    is_right = page.exists() and page.read_bytes() == PAGE and seen == expected
    return f"{browser}, {title}, {' then '.join(expected)}", "" if is_right else f"{' then '.join(seen)}: {result.stderr.strip()[-100:]}"


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: handshakes.py CLIENT")
    client = pathlib.Path(sys.argv[1]).resolve()
    first = int(os.environ.get("FIRST_PORT", 13800))
    can_pack = "-cert_comp " in subprocess.run(["openssl", "s_server", "-help"], capture_output=True, text=True).stderr
    with tempfile.TemporaryDirectory() as name:
        folder = pathlib.Path(name)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", folder / "ca.key", "-out", folder / "ca.pem", "-subj", "/CN=root", "-days", "5", *CA)
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", folder / "site.key", "-out", folder / "site.csr", "-subj", "/CN=site")
        (folder / "site.ext").write_text(SITE)
        openssl("x509", "-req", "-in", folder / "site.csr", "-CA", folder / "ca.pem", "-CAkey", folder / "ca.key", "-extfile", folder / "site.ext", "-out", folder / "site.pem", "-days", "5")
        serial = subprocess.run(["openssl", "x509", "-in", folder / "site.pem", "-noout", "-serial"], check=True, capture_output=True, text=True).stdout.strip().split("=")[1]
        (folder / "index").write_text(f"V\t400101000000Z\t\t{serial}\tunknown\t/CN=site\n")
        signer = ["-index", folder / "index", "-CA", folder / "ca.pem", "-rsigner", folder / "ca.pem", "-rkey", folder / "ca.key"]
        openssl("ocsp", *signer, "-issuer", folder / "ca.pem", "-cert", folder / "site.pem", "-no_nonce", "-noverify", "-respout", folder / "site.ocsp")
        (folder / "one").write_bytes(b"HTTP/1.1 302 Found\r\nLocation: /two\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        (folder / "two").write_bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n" + PAGE)
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            jobs = [pool.submit(play, client, folder, first + i, *each) for i, each in enumerate(plays(can_pack))]
            failures = 0
            for job in jobs:
                title, trouble = job.result()
                failures += trouble != ""
                print(f"FAILED   {title}: got {trouble}" if trouble else f"ok       {title}")
    if not can_pack:
        print("skipped  packed certificates: this openssl cannot pack them")
    print(f"{len(jobs)} handshakes, {failures} failures")
    sys.exit(failures > 0)


main()
