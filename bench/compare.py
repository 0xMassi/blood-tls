#!/usr/bin/env python3
import concurrent.futures, csv, os, pathlib, shutil, statistics, subprocess, sys, tempfile, time

if len(sys.argv) != 2:
    sys.exit("usage: bench/compare.py RATTLE_TLS_CHECKOUT")
here = pathlib.Path(__file__).resolve().parent
rust = pathlib.Path(sys.argv[1]).resolve()
work = pathlib.Path(tempfile.mkdtemp())
CLIENTS = ["rust", "rust-checked", "blood"]
PORT = 4790
SIZE = 32 << 20
environment = {**os.environ, "HOME": str(work / "home")}
out = csv.writer(open(here / "results.csv", "w"), lineterminator="\n")
out.writerow(["test", "what", "client", "run", "value", "unit"])


def run(*command, **options):
    return subprocess.run([str(c) for c in command], check=True, capture_output=True, text=True, **options).stdout


def record(test, what, client, turn, value, unit):
    out.writerow([test, what, client, turn, f"{value:.3f}", unit])
    seen.setdefault((test, what, unit), {}).setdefault(client, []).append(value)


def build():
    source = work / "source"
    shutil.copytree(rust / "client/src", source)
    shutil.copy(here / "primitives.rs", source)
    flags = {"rust": [], "rust-checked": ["-C", "overflow-checks=on"]}
    for turn in range(3):
        for client in CLIENTS[:2]:
            start = time.monotonic()
            run("rustc", "--edition", "2024", "-O", *flags[client], source / "main.rs", "-o", work / client)
            record("build", "client", client, turn, time.monotonic() - start, "s")
        package = work / f"blood-{turn}"
        shutil.copytree(here.parent, package, ignore=shutil.ignore_patterns(".git", ".blood"))
        start = time.monotonic()
        run("blood", "build", "-o", work / "blood", cwd=package)
        record("build", "client", "blood", turn, time.monotonic() - start, "s")
    for client in CLIENTS[:2]:
        run("rustc", "--edition", "2024", "-O", *flags[client], source / "primitives.rs", "-o", work / f"{client}-primitives")
    manifest = package / "package.blood"
    manifest.write_text(manifest.read_text().replace("blood_tls.main", "blood_tls.bench.main"))
    run("blood", "build", "-o", work / "blood-primitives", cwd=package)
    for client in CLIENTS:
        record("size", "client", client, 0, (work / client).stat().st_size / 1024, "KB")


def primitives():
    for turn in range(5):
        for client in CLIENTS:
            for line in run(work / f"{client}-primitives").splitlines():
                what, nanoseconds = line.split(",")
                record("primitive", what, client, turn, int(nanoseconds) / 1000, "us")


def fetch(client, url, trust=None):
    extra = {"SSL_CERT_FILE": str(trust)} if trust else {}
    done = subprocess.run([work / client, url, os.devnull], capture_output=True, text=True, env={**environment, **extra})
    cells = (done.stdout.strip().splitlines() or ["000"])[-1].split(",")
    if cells[-1] == "000":
        return None, done.stderr.strip()
    names = ["dns", "connect", "tls", "ttfb", "total"]
    if client != "blood":
        names.insert(3, "revocation")
    return dict(zip(names, map(float, cells[1:-1]))), cells[-1]


def certificates():
    extensions = {
        "root": "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
        "site": "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n",
    }
    for name, text in extensions.items():
        (work / f"{name}.ext").write_text(text)
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", work / f"{name}.key")
        run("openssl", "req", "-new", "-key", work / f"{name}.key", "-subj", f"/CN={name}", "-out", work / f"{name}.csr")
        signer = ["-key", work / "root.key"] if name == "root" else ["-CA", work / "root.pem", "-CAkey", work / "root.key"]
        run("openssl", "x509", "-req", "-in", work / f"{name}.csr", *signer, "-extfile", work / f"{name}.ext", "-days", 5, "-out", work / f"{name}.pem")


def local():
    certificates()
    (work / "small").write_text("hello\n")
    (work / "large").write_bytes(os.urandom(1 << 20) * (SIZE >> 20))
    suites = ["TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"]
    servers = []
    try:
        for i, suite in enumerate(suites):
            servers.append(subprocess.Popen(
                ["openssl", "s_server", "-accept", f"127.0.0.1:{PORT + i}", "-tls1_3", "-WWW", "-quiet", "-ciphersuites", suite,
                 "-key", "site.key", "-cert", "site.pem"], cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(1)
        for turn in range(60):
            for client in CLIENTS:
                times, status = fetch(client, f"https://localhost:{PORT}/small", work / "root.pem")
                if times is None:
                    sys.exit(f"{client}: {status}")
                record("handshake", "this machine", client, turn, times["tls"], "ms")
        for turn in range(5):
            for i, suite in enumerate(suites):
                for client in CLIENTS:
                    times, status = fetch(client, f"https://localhost:{PORT + i}/large", work / "root.pem")
                    if times is None:
                        sys.exit(f"{client}: {status}")
                    body = times["total"] - sum(v for k, v in times.items() if k != "total")
                    record("download", suite, client, turn, SIZE / 1e6 / (body / 1000), "MB/s")
    finally:
        for server in servers:
            server.kill()


def live():
    urls = (rust / "bench/urls.txt").read_text().split()

    def visit(url):
        rows = []
        for turn in range(10):
            for client in ("rust", "blood"):
                rows.append((turn, client, fetch(client, url)))
        return url, rows

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for url, rows in pool.map(visit, urls):
            for turn, client, (times, status) in rows:
                if times is None:
                    print(f"{url} {client} run {turn}: {status}", file=sys.stderr)
                    continue
                for step in ("dns", "connect", "tls", "ttfb"):
                    record("live " + step, url, client, turn, times[step], "ms")


seen = {}
(work / "home").mkdir()
try:
    for step in (build, primitives, local, live):
        start = time.monotonic()
        step()
        print(f"{step.__name__}: {time.monotonic() - start:.0f} s", file=sys.stderr)
finally:
    shutil.rmtree(work)

print(f"{'median':52}{'unit':>6}" + "".join(f"{c:>14}" for c in CLIENTS) + "   runs")
for (test, what, unit), values in seen.items():
    cells = "".join(f"{statistics.median(values[c]):14.2f}" if c in values else " " * 14 for c in CLIENTS)
    print(f"{test + ' ' + what:52}{unit:>6}{cells}   " + "/".join(str(len(values.get(c, []))) for c in CLIENTS))
