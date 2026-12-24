#!/usr/bin/env python3
import argparse, concurrent.futures, csv, fcntl, hashlib, os, pathlib, re, shutil, statistics, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
RIVALS = HERE / "rivals"
CACHE = pathlib.Path.home() / ".cache/blood-tls/rivals"
RESULTS = HERE / "scoreboard"
OPENSSL = pathlib.Path(os.environ.get("OPENSSL3", "/opt/homebrew/opt/openssl@3"))
BORING_TAG, BORING_COMMIT = "0.20261208.0", "c7106ddc0d6b65b3bfbc82513f521ab7f53dbe94"
PORT = int(os.environ.get("FIRST_PORT", 24000))
LARGE = 32 << 20
SUITES = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]
SECTIONS = ["handshake", "bulk", "primitives", "weight"]
FIELDS = ["section", "row", "unit", "client", "runs", "median", "low", "high", "ratio", "note"]
RISING = ("MB/s", "1/s")
ABOUT = {
    "rust-aws": "rustls 0.23.49 with aws-lc-rs 1.20.0, cargo release",
    "rust-ring": "rustls 0.23.49 with ring 0.17.14, cargo release",
    "openssl": "clang -O2, linked to Homebrew's shared libraries",
    "boringssl": f"BoringSSL {BORING_TAG}, cmake Release, static, client by clang++ -O2 with -dead_strip",
}
NOTES = {
    "first handshake, X25519MLKEM768": "a new process each time. aws-lc spends about 20 ms seeding its random generator once per process. ring has no ML-KEM. Blood's hello makes a second X25519 key, as Chrome's does; the rivals reuse the first.",
    "first handshake, X25519": "Blood and the twin run their Safari profile here, the one without ML-KEM.",
    "whole command": "outside clock, from start to exit, writing the file and Blood's revocation step included (it needs no network: the certificates live 5 days and name no source)",
    "resumed handshake, second in a process": "Blood and the twin resume after a redirect that closes the connection, the rivals on their second fetch",
    "start-up": "run with no arguments, until it exits",
    "allocations, one fetch": "Blood and Go hand out small blocks from pools of their own, so their runtimes count. For the rest, calls to the system allocator, caught from outside.",
    "memory, 24 at once": "Blood and the twin run as libraries inside examples/host.rs, the rivals share one configuration between threads",
    "program": "openssl keeps its library outside the program: compare it in the third row",
    "program and its libraries": "stripped, plus libssl and libcrypto for the client that needs them",
    "P-256 shared secret": "ring keeps no key between calls, so its shared secrets include drawing a fresh one",
}


def run(*command, **options):
    done = subprocess.run([str(c) for c in command], capture_output=True, text=True, **options)
    if done.returncode != 0:
        sys.exit(f"{' '.join(str(c) for c in command)[:300]}\n{done.stdout[-3000:]}{done.stderr[-3000:]}")
    return done.stdout


def together(*commands):
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for one in [pool.submit(run, *command, cwd=folder) for folder, *command in commands]:
            one.result()


class Lock:
    def __init__(self, name):
        self.path = f"/tmp/blood-tls-{name}.lock"

    def __enter__(self):
        parent = os.getppid()
        while parent > 1:
            row = subprocess.run(["ps", "-o", "ppid=,command=", "-p", str(parent)], capture_output=True, text=True).stdout.split(None, 1)
            if len(row) < 2:
                break
            if "lockf" in row[1].split(None, 1)[0] and self.path in row[1]:
                self.file = None
                return
            parent = int(row[0])
        self.file = open(self.path, "a")
        fcntl.flock(self.file, fcntl.LOCK_EX)

    def __exit__(self, *_):
        if self.file:
            self.file.close()


def digest(folder):
    seen = hashlib.sha256()
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        seen.update(str(path.relative_to(folder)).encode() + path.read_bytes())
    return seen.hexdigest()[:16]


def build_rivals():
    ready = CACHE / f"{digest(RIVALS)}"
    if (ready / "done").exists():
        return ready
    with Lock("heavy"):
        ready.mkdir(parents=True, exist_ok=True)
        boring = CACHE / f"boringssl-{BORING_TAG}"
        if not boring.exists():
            run("git", "clone", "-q", "--depth", 1, "--branch", BORING_TAG, "https://boringssl.googlesource.com/boringssl", boring)
        if run("git", "rev-parse", "HEAD", cwd=boring).strip() != BORING_COMMIT:
            sys.exit("BoringSSL is not at the pinned commit")
        run("cmake", "-S", ".", "-B", "build", "-DCMAKE_BUILD_TYPE=Release", cwd=boring)
        run("cmake", "--build", "build", "--target", "ssl", "crypto", "-j", 6, cwd=boring)
        flags = ["-O2", "-Wall", "-Wextra"]
        shared = [f"-I{OPENSSL}/include", f"-L{OPENSSL}/lib", "-lssl", "-lcrypto"]
        static = [f"-I{boring}/include", boring / "build/libssl.a", boring / "build/libcrypto.a"]
        jobs = [(RIVALS / "rust", "cargo", "build", "--release", "--locked", "-j", 3, "--features", feature, "--target-dir", CACHE / f"target-{feature}") for feature in ("aws", "ring")]
        jobs.append((RIVALS, "clang", *flags, "server.c", *shared, "-o", ready / "server"))
        jobs.append((RIVALS, "clang", *flags, "-dynamiclib", "allocations.c", "-o", ready / "allocations.dylib"))
        for program, suffix in (("client", ""), ("primitives", "-primitives")):
            jobs.append((RIVALS, "clang", *flags, f"{program}.c", *shared, "-o", ready / f"openssl{suffix}"))
            jobs.append((RIVALS, "clang++", "-std=c++17", *flags, "-x", "c++", f"{program}.c", "-x", "none", *static, "-Wl,-dead_strip", "-o", ready / f"boringssl{suffix}"))
            jobs.append((RIVALS / "go", "go", "build", "-o", ready / f"go{suffix}", f"./{program}"))
        together(*jobs)
        for feature in ("aws", "ring"):
            shutil.copy(CACHE / f"target-{feature}/release/client", ready / f"rust-{feature}")
            shutil.copy(CACHE / f"target-{feature}/release/primitives", ready / f"rust-{feature}-primitives")
        (ready / "done").touch()
    return ready


def build_twin(checkout, rivals):
    source = checkout / "client"
    kept = CACHE / f"twin-{digest(source / 'src')}-{rivals.name}"
    if not (kept / "done").exists():
        with Lock("heavy"):
            shutil.rmtree(kept, ignore_errors=True)
            shutil.copytree(source, kept / "client", ignore=shutil.ignore_patterns("target"))
            shutil.copy(HERE / "primitives.rs", kept / "client/src")
            shutil.copy(RIVALS / "extra.rs", kept / "client/src")
            programs = (("main", "twin"), ("primitives", "twin-primitives"), ("extra", "twin-extra"))
            together(
                *[(kept, "rustc", "--edition", "2024", "-O", kept / f"client/src/{name}.rs", "-o", kept / output) for name, output in programs],
                (kept / "client", "cargo", "build", "--release", "--quiet", "--example", "host", "--target-dir", kept / "target"),
            )
            shutil.copy(kept / "target/release/examples/host", kept / "twin-host")
            shutil.rmtree(kept / "target")
            (kept / "done").touch()
    return kept


def build_blood(checkout, name, sections):
    run("blood", "build", "-o", work / name, cwd=checkout)
    if "primitives" in sections:
        run("blood", "build", "blood_tls.bench.main", "-o", work / f"{name}-primitives", cwd=checkout)
        if (checkout / "bench/extra.blood").exists():
            run("blood", "build", "blood_tls.extra.main", "-o", work / f"{name}-extra", cwd=checkout)
    if {"handshake", "weight"} & {*sections} and (checkout / "bench/repeat.blood").exists():
        run("blood", "build", "blood_tls.repeat.main", "-o", work / f"{name}-repeat", cwd=checkout)
    if "weight" in sections:
        folder = work / f"{name}-library"
        folder.mkdir()
        run("blood", "build", ".", "--emit", "cdylib", "-o", folder / "libblood_tls.dylib", cwd=checkout)
        run("rustc", "--edition", "2024", "-O", checkout / "examples/host.rs", "-L", folder, "-C", f"link-arg=-Wl,-rpath,{folder}", "-o", work / f"{name}-host")


def certificates():
    authority = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
    site = "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n"
    tool = OPENSSL / "bin/openssl"
    for name, signer, text in (("root", None, authority), ("middle", "root", authority), ("site", "middle", site)):
        (work / f"{name}.ext").write_text(text)
        run(tool, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", work / f"{name}.key")
        run(tool, "req", "-new", "-key", work / f"{name}.key", "-subj", f"/CN={name}", "-out", work / f"{name}.csr")
        by = ["-CA", work / f"{signer}.pem", "-CAkey", work / f"{signer}.key"] if signer else ["-key", work / "root.key"]
        run(tool, "x509", "-req", "-in", work / f"{name}.csr", *by, "-extfile", work / f"{name}.ext", "-days", 5, "-out", work / f"{name}.pem")
    (work / "chain.pem").write_text((work / "site.pem").read_text() + (work / "middle.pem").read_text())
    public = pathlib.Path("/etc/ssl/cert.pem")
    (work / "public.pem").write_text((public.read_text() if public.exists() else "") + (work / "root.pem").read_text())


class Server:
    def __init__(self):
        self.path = work / "server.log"
        self.process = subprocess.Popen([rivals / "server", str(PORT), work / "chain.pem", work / "site.key"], stdout=open(self.path, "w"))
        self.log = open(self.path)
        for _ in range(100):
            if self.log.readline() == "ready\n":
                return
            time.sleep(0.02)
        self.process.kill()
        sys.exit("the server did not start")

    def expect(self, client, lines):
        seen = self.log.read().splitlines()
        if seen != lines:
            sys.exit(f"{client}: expected {lines[:3]}, the server saw {seen[:3]}")


class Fetch:
    def __init__(self, command, environment={}, is_measured=False):
        kept = {**os.environ, "HOME": str(work / "home"), "SSL_CERT_FILE": str(work / "root.pem"), **environment}
        command = [str(c) for c in (["/usr/bin/time", "-l"] if is_measured else []) + command]
        with open(work / "out", "w+") as out, open(work / "err", "w+") as err:
            start = time.perf_counter()
            pid = os.posix_spawn(command[0], command, kept, file_actions=[(os.POSIX_SPAWN_DUP2, out.fileno(), 1), (os.POSIX_SPAWN_DUP2, err.fileno(), 2)])
            _, status, usage = os.wait4(pid, 0)
            self.wall = (time.perf_counter() - start) * 1000
            self.code = os.waitstatus_to_exitcode(status)
            self.cpu = (usage.ru_utime + usage.ru_stime) * 1000
            out.seek(0)
            err.seek(0)
            self.out, self.err = out.read(), err.read()
        if self.code != 0 and len(command) > 1:
            sys.exit(f"{' '.join(command)[:300]}: exit {self.code}\n{self.out[-500:]}{self.err[-500:]}")

    def steps(self):
        names = ["dns", "connect", "tls", "revocation", "first", "total"]
        lines = [line.split(",") for line in self.out.splitlines()]
        if not lines or {cells[-1] for cells in lines} - {"200", "302"}:
            sys.exit(f"answer {self.out[-500:]}")
        return [dict(zip(names, map(float, cells[1:-1]))) for cells in lines]

    def kilobytes(self, name):
        return int(re.search(rf"(\d+)\s+{name}", self.err)[1]) / 1024


def turns(count, clients):
    for turn in range(count):
        at = turn % len(clients)
        yield from clients[at:] + clients[:at]


def record(row, unit, client, value):
    rows.setdefault((row, unit), {}).setdefault(client, []).append(value)


def url(path, door=0):
    return f"https://localhost:{PORT + door}{path}"


def hybrid(client):
    return "x25519" if client == "rust-ring" else "X25519MLKEM768"


def is_browser(client):
    return client in own or client == "rust-twin"


def handshake():
    with_hybrid = [c for c in clients if c != "rust-ring"]
    for client in turns(30, with_hybrid):
        done = Fetch([programs[client], url("/small"), work / "body"])
        server.expect(client, [f"{SUITES[0]} X25519MLKEM768 full"])
        [steps] = done.steps()
        record("first handshake, X25519MLKEM768", "ms", client, steps["tls"])
        record("first fetch, start to first byte", "ms", client, sum(steps[k] for k in ("dns", "connect", "tls", "first")))
        record("whole command", "ms", client, done.wall)
    for client in turns(30, clients):
        done = Fetch([programs[client], "--safari" if is_browser(client) else "--x25519", url("/small"), work / "body"])
        server.expect(client, [f"{SUITES[0]} x25519 full"])
        record("first handshake, X25519", "ms", client, done.steps()[0]["tls"])
    for group, able in (("X25519MLKEM768", with_hybrid), ("X25519", clients)):
        for client in turns(6, [c for c in able if not is_browser(c) or pathlib.Path(f"{programs[c]}-repeat").exists()]):
            is_plain = group == "X25519"
            if is_browser(client):
                command = [f"{programs[client]}-repeat", 21, url("/small"), *(["safari"] if is_plain else [])]
            else:
                command = [programs[client], *(["--x25519"] if is_plain else []), "--times", 21, url("/small")]
            done = Fetch(command)
            server.expect(client, [f"{SUITES[0]} {group.lower() if is_plain else group} full"] * 21)
            for steps in done.steps()[1:]:
                record(f"later handshakes, {group}", "ms", client, steps["tls"])
                if not is_plain:
                    record("later fetches, request to first byte", "ms", client, steps["first"])
                    record("later fetches, start to first byte", "ms", client, sum(steps[k] for k in ("dns", "connect", "tls", "first")))
    for client in turns(30, with_hybrid):
        words = [url("/again")] if is_browser(client) else ["--resume", "--times", 2, url("/small")]
        done = Fetch([programs[client], *words, work / "body"])
        server.expect(client, [f"{SUITES[0]} X25519MLKEM768 {kind}" for kind in ("full", "resumed")])
        record("resumed handshake, second in a process", "ms", client, done.steps()[-1]["tls"])


def speed(done):
    [steps] = done.steps()
    return LARGE / 1e3 / (steps["total"] - sum(v for k, v in steps.items() if k != "total"))


def bulk():
    for client in turns(7, ["openssl", *(c for c in clients if c in own)]):
        record("32 MB without encryption", "MB/s", client, speed(Fetch([programs[client], f"http://localhost:{PORT + 3}/large", work / "body"])))
    for door, suite in enumerate(SUITES):
        name = suite[4:].rsplit("_", 1)[0].replace("_", "-")
        for client in turns(7, clients):
            done = Fetch([programs[client], url("/large", door), work / "body"])
            server.expect(client, [f"{suite} {hybrid(client)} full"])
            record(f"32 MB {name}", "MB/s", client, speed(done))
            record(f"32 MB {name}, processor time", "ms", client, done.cpu)


def primitives():
    text = (HERE / "primitives.blood").read_text()
    names = ["MODULUS", "PKCS1", "PSS", "EC_KEY", "EC_SIGNATURE", "EC_KEY_384", "EC_SIGNATURE_384"]
    inputs = [re.search(rf'const {name}: str = "([0-9a-f]+)"', text)[1] for name in names]
    order = []
    for client in turns(3, [c for c in clients if pathlib.Path(f"{programs[c]}-primitives").exists()]):
        out = Fetch([f"{programs[client]}-primitives", *([] if is_browser(client) else inputs)]).out
        if is_browser(client) and pathlib.Path(f"{programs[client]}-extra").exists():
            out += Fetch([f"{programs[client]}-extra"]).out
        for line in out.splitlines():
            name, nanoseconds = line.split(",")
            record(name, "us", client, float(nanoseconds) / 1000)
    ordered = sorted(rows)
    kept = {key: rows[key] for key in ordered}
    rows.clear()
    rows.update(kept)


def weight():
    for client in turns(30, clients):
        record("start-up", "ms", client, Fetch([programs[client]]).wall)
    for name, trust, count in (("one authority", "root.pem", 30), ("all public authorities", "public.pem", 15)):
        for client in turns(count, clients):
            done = Fetch([programs[client], url("/small"), work / "body"], {"SSL_CERT_FILE": str(work / trust)})
            record(f"processor time, one fetch, {name}", "ms", client, done.cpu)
    for name, path in (("one fetch", "/small"), ("32 MB", "/large")):
        for client in turns(5, clients):
            done = Fetch([programs[client], url(path), work / "body"], is_measured=True)
            record(f"memory, {name}", "KB", client, done.kilobytes("maximum resident set size"))
            record(f"own memory, {name}", "KB", client, done.kilobytes("peak memory footprint"))
    hosts = {c: pathlib.Path(f"{programs[c]}-host") for c in clients if is_browser(c)}
    able = [c for c in clients if c not in hosts or hosts[c].exists()]
    for fetches in (24, 240):
        for client in turns(5, able):
            many = [hosts[client], "--allow-private", *[url("/small")] * fetches] if client in hosts else [programs[client], "--threads", 24, "--times", fetches // 24, url("/small")]
            done = Fetch(many, is_measured=fetches == 24)
            if done.out.count(" 000 ") or (client in hosts and done.out.count(" 200 ") != fetches):
                sys.exit(f"{client}: {done.out[-500:]}")
            if fetches == 24:
                record("memory, 24 at once", "KB", client, done.kilobytes("maximum resident set size"))
                record("own memory, 24 at once", "KB", client, done.kilobytes("peak memory footprint"))
            else:
                record("processor time per fetch, 240 on 24 threads", "ms", client, done.cpu / fetches)
                record("fetches per second, 24 threads", "1/s", client, fetches / done.wall * 1000)
    for client in turns(3, [c for c in clients if c not in own or pathlib.Path(f"{programs[c]}-repeat").exists()]):
        counted = work / "counted"
        counted.unlink(missing_ok=True)
        command = [f"{programs[client]}-repeat", 1, url("/small")] if client in own else [programs[client], url("/small"), work / "body"]
        done = Fetch(command, {"DYLD_INSERT_LIBRARIES": str(rivals / "allocations.dylib"), "ALLOCATIONS": str(counted)})
        seen = re.search(r"allocations (\d+) (\d+)", done.err)
        calls, size = map(int, seen.groups()) if seen else (int.from_bytes(counted.read_bytes()[at : at + 8], "little") for at in (0, 8))
        record("allocations, one fetch", "calls", client, calls)
        record("bytes allocated, one fetch", "KB", client, size / 1024)
    for client in clients:
        stripped = work / "stripped"
        shutil.copy(programs[client], stripped)
        run("strip", stripped)
        extra = sum((OPENSSL / f"lib/{name}.3.dylib").stat().st_size for name in ("libssl", "libcrypto")) if client == "openssl" else 0
        record("program", "KB", client, pathlib.Path(programs[client]).stat().st_size / 1024)
        record("program, stripped", "KB", client, stripped.stat().st_size / 1024)
        record("program and its libraries", "KB", client, (stripped.stat().st_size + extra) / 1024)


def save(section):
    ceiling = max((statistics.median(v) for (row, _), all in rows.items() if row == "32 MB without encryption" for v in all.values()), default=None)
    with open(RESULTS / f"{section}.csv", "w") as file:
        out = csv.DictWriter(file, FIELDS, lineterminator="\n")
        out.writeheader()
        for (row, unit), values in rows.items():
            medians = {c: statistics.median(v) for c, v in values.items()}
            rising = unit in RISING
            others = [m for c, m in medians.items() if c not in own]
            best = (max if rising else min)(others) if others else None
            for client in [c for c in clients if c in values]:
                ordered, mine = sorted(values[client]), medians[client]
                quarter = len(ordered) // 4
                ratio = f"{best / mine if rising else mine / best:.3f}" if best and client in own else ""
                is_capped = unit == "MB/s" and "encryption" not in row and mine > 0.7 * ceiling
                out.writerow(dict(zip(FIELDS, [section, row, unit, client, len(ordered), f"{mine:.4g}" if mine < 1000 else f"{mine:.0f}",
                                               f"{ordered[quarter]:.4g}", f"{ordered[-1 - quarter]:.4g}", ratio, "near the machine's limit" if is_capped else ""])))


def versions():
    facts = {
        "server": run(OPENSSL / "bin/openssl", "version").split("(")[0].strip() + ", encrypts each answer whole before sending it",
        "openssl": run(OPENSSL / "bin/openssl", "version").split("(")[0].strip() + ", " + ABOUT["openssl"],
        "blood": run("blood", "--version").strip() + ", blood build",
        "go": run("go", "version").strip() + ", go build",
        "rust-twin": run("rustc", "--version").strip() + ", rustc -O",
        "machine": run("sysctl", "-n", "machdep.cpu.brand_string").strip() + ", load " + " ".join(f"{x:.1f}" for x in os.getloadavg()),
    }
    with open(RESULTS / "versions.csv", "w") as file:
        out = csv.DictWriter(file, FIELDS, lineterminator="\n")
        out.writeheader()
        for client, about in {**ABOUT, **facts}.items():
            out.writerow({"section": "versions", "client": client, "note": about})


def short(text):
    value = float(text)
    return f"{value:.0f}" if value >= 1000 else f"{value:.3g}" if value < 1 else f"{value:.4g}"


def is_close(cells):
    span = lambda cell: (float(cell["low"]), float(cell["high"]))
    rivals = [cell for name, cell in cells.items() if name not in ("blood", "against")]
    best = (max if cells["blood"]["unit"] in RISING else min)(rivals, key=lambda cell: float(cell["median"]))
    return max(span(best)[0], span(cells["blood"])[0]) <= min(span(best)[1], span(cells["blood"])[1])


def show():
    lost = total = 0
    for section in [*SECTIONS, "versions"]:
        path = RESULTS / f"{section}.csv"
        if not path.exists():
            continue
        lines = list(csv.DictReader(open(path)))
        if section == "versions":
            print("\nVERSIONS")
            for line in lines:
                print(f"  {line['client']:12}{line['note']}")
            continue
        columns = list(dict.fromkeys(line["client"] for line in lines))
        columns.sort(key=lambda c: (["blood", "against"].index(c) if c in ("blood", "against") else 2))
        print(f"\n{section.upper()}: median, and the middle half of the runs below it")
        print(f"{'':42}{'unit':>6}" + "".join(f"{c:>13}" for c in columns) + "   blood / best rival")
        for row in dict.fromkeys(line["row"] for line in lines):
            cells = {line["client"]: line for line in lines if line["row"] == row}
            unit = next(iter(cells.values()))["unit"]
            mark = lambda c: "^" if cells[c]["note"] else ""
            first = "".join(f"{short(cells[c]['median']) + mark(c):>13}" if c in cells else f"{'-':>13}" for c in columns)
            second = "".join(f"{short(cells[c]['low']) + '-' + short(cells[c]['high']):>13}" if c in cells else " " * 13 for c in columns)
            verdict = ""
            if "blood" in cells and cells["blood"]["ratio"]:
                ratio = float(cells["blood"]["ratio"])
                total += 1
                lost += ratio > 1
                verdict = f"{ratio:8.2f}{'  LOSES' if ratio > 1 else ''}{'  within the spread' if is_close(cells) else ''}"
                if "against" in cells:
                    old, new = float(cells["against"]["ratio"]), ratio
                    verdict += f"   ({new / old:.2f} of the other Blood)"
            print(f"{row:42}{unit:>6}{first}{verdict}")
            if any(line["low"] != line["high"] for line in cells.values()):
                print(f"{'':48}{second}")
            if row in NOTES:
                print(f"    {NOTES[row]}")
        if section == "bulk":
            print("  ^ above 70% of the unencrypted speed: the machine limits this number, compare processor time instead")
    print(f"\nBlood loses {lost} of {total} rows. Below 1.00 Blood is ahead, whatever the unit.")


parser = argparse.ArgumentParser(description="Compare blood-tls with other TLS clients. Takes the benchmark lock itself.")
parser.add_argument("sections", nargs="*", help=f"{', '.join(SECTIONS)}, show or save; all sections when left out")
parser.add_argument("--against", type=pathlib.Path, help="a second Blood checkout, or a built client")
parser.add_argument("--twin", type=pathlib.Path, help="checkout of the Rust twin")
options = parser.parse_args()
wanted = options.sections or SECTIONS
if set(wanted) - {*SECTIONS, "show", "save"}:
    parser.error("no such section")
RESULTS.mkdir(exist_ok=True)
(RESULTS / ".gitignore").write_text("*\n")
sections = [s for s in SECTIONS if s in wanted]
if sections:
    work = pathlib.Path(tempfile.mkdtemp())
    server = None
    try:
        (work / "home").mkdir()
        rivals = build_rivals()
        programs, own = {"blood": work / "blood"}, {"blood"}
        build_blood(ROOT, "blood", sections)
        if options.against:
            own.add("against")
            programs["against"] = work / "against"
            if options.against.is_dir():
                build_blood(options.against.resolve(), "against", sections)
            else:
                shutil.copy(options.against, programs["against"])
        programs.update({name: rivals / name for name in ("rust-aws", "rust-ring", "go", "openssl", "boringssl")})
        if options.twin:
            programs["rust-twin"] = build_twin(options.twin.resolve(), rivals) / "twin"
        clients = list(programs)
        certificates()
        versions()
        for section in sections:
            rows = {}
            with Lock("bench"):
                start = time.monotonic()
                server = Server()
                globals()[section]()
                server.process.kill()
                print(f"{section}: {time.monotonic() - start:.0f} s", file=sys.stderr)
            save(section)
    finally:
        if server:
            server.process.kill()
            server.process.wait()
        shutil.rmtree(work)
if "save" in wanted:
    lines = [line for s in [*SECTIONS, "versions"] if (RESULTS / f"{s}.csv").exists() for line in csv.DictReader(open(RESULTS / f"{s}.csv"))]
    with open(HERE / "scoreboard.csv", "w") as file:
        out = csv.DictWriter(file, FIELDS, lineterminator="\n")
        out.writeheader()
        out.writerows(lines)
show()
