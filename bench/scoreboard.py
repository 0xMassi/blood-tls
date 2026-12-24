#!/usr/bin/env python3
import argparse, concurrent.futures, csv, ctypes, fcntl, hashlib, math, os, pathlib, random, re, shutil, statistics, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
RIVALS = HERE / "rivals"
CACHE = pathlib.Path.home() / ".cache/blood-tls/rivals"
RESULTS = HERE / "scoreboard"
OPENSSL = pathlib.Path(os.environ.get("OPENSSL3", "/opt/homebrew/opt/openssl@3"))
BORING_TAG, BORING_COMMIT = "0.20261208.0", "c7106ddc0d6b65b3bfbc82513f521ab7f53dbe94"
PORT = int(os.environ.get("FIRST_PORT", 14200))
LARGE = 32 << 20
SUITES = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]
SECTIONS = ["handshake", "first", "bulk", "primitives", "weight"]
EXTRA = ["proof", "show", "save"]
BLOOD_BUILD = ["blood", "build", "--lto", "thin"]
RIVAL_NAMES = ["rust-aws", "rust-ring", "go", "openssl", "boringssl"]
KINDS = ["p256", "rsa", "p384"]
PLAIN, ONLY_X25519 = 3, 4
DOORS = {"P-256 chain": (0, "p256"), "RSA-2048 chain": (5, "rsa"), "P-384 authority": (6, "p384"), "server without ML-KEM": (ONLY_X25519, "p256")}
ROUNDS, SECONDS = 25, 54
FIELDS = ["section", "row", "unit", "client", "runs", "median", "low", "high", "ratio", "from", "to", "verdict", "note"]
RISING = ("MB/s", "1/s")
TICK = 125 / 3
ABOUT = {
    "rust-aws": "rustls 0.23.49 with aws-lc-rs 1.20.0, cargo release, lto fat, codegen-units 1",
    "rust-ring": "rustls 0.23.49 with ring 0.17.14, cargo release, lto fat, codegen-units 1",
    "openssl": "clang -O2, linked to Homebrew's shared libraries, so no lto across them",
    "boringssl": f"BoringSSL {BORING_TAG}, cmake Release with -flto=thin, static, client by clang++ -O2 -flto=thin -dead_strip",
}
HYBRID = "key exchange X25519MLKEM768 for every client, as the server reports it"
WORK = """  The same work for all: three signatures (the site's certificate, the middle one, the handshake), the name, the dates, and authorities read once before the clock starts.
  The server reports the key exchange of every handshake, and the run stops if one client differs. ring has no ML-KEM, so it is only in the last row.
  Not the same: Blood sends Chrome's hello, 1908 bytes against 1449 to 1494. openssl sends only the ML-KEM key, the others a plain X25519 key as well.
  Not in these rows: on a public site Blood's command also checks at least two signatures of public logs, which no rival does. The authority here is private."""
NOTES = {
    "P-256 chain, ms": f"{HYBRID}. Every client stays running and is asked for one handshake at a time, in a new random order each round. Connecting is outside the clock. The interval is taken over the calmest quarter of the run: a busy machine slows every client and hides part of the difference between them.",
    "P-256 chain, instructions": "processor time, cycles and instructions are the system's count for the process, over connect, handshake and close",
    "RSA-2048 chain, ms": f"{HYBRID}. Every key and signature in the chain is RSA-2048",
    "P-384 authority, ms": f"{HYBRID}. Root and middle authority on P-384, the site on P-256",
    "server without ML-KEM, ms": "key exchange x25519 for every client, as the server reports it. Blood still makes the ML-KEM key it cannot use here, as the browser does. The rivals run without one.",
    "first handshake": "a new process each time. aws-lc spends about 20 ms seeding its random generator once per process. ring has no ML-KEM.",
    "first handshake, server without ML-KEM": "Blood and the twin still make the ML-KEM key they cannot use here, the rivals do not",
    "whole command": "outside clock, from start to exit, writing the file and Blood's revocation step included (it needs no network: the certificates live 5 days and name no source)",
    "resumed handshake, second in a process": "Blood and the twin resume after a redirect that closes the connection, the rivals on their second fetch",
    "start-up": "run with no arguments, until it exits",
    "allocations, one fetch": "Blood and Go hand out small blocks from pools of their own, so their runtimes count. For the rest, calls to the system allocator, caught from outside.",
    "memory, 24 at once": "Blood and the twin run as libraries inside examples/host.rs, the rivals share one configuration between threads",
    "program, stripped": "with the size of libssl and libcrypto added for openssl, which keeps them outside",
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
        run("cmake", "-S", ".", "-B", "build-lto", "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_C_FLAGS=-flto=thin", "-DCMAKE_CXX_FLAGS=-flto=thin", cwd=boring)
        run("cmake", "--build", "build-lto", "--target", "ssl", "crypto", "-j", 6, cwd=boring)
        flags = ["-O2", "-Wall", "-Wextra"]
        shared = [f"-I{OPENSSL}/include", f"-L{OPENSSL}/lib", "-lssl", "-lcrypto"]
        static = [f"-I{boring}/include", boring / "build-lto/libssl.a", boring / "build-lto/libcrypto.a"]
        jobs = [(RIVALS / "rust", "cargo", "build", "--release", "--locked", "-j", 3, "--features", feature, "--target-dir", CACHE / f"target-{feature}") for feature in ("aws", "ring")]
        jobs.append((RIVALS, "clang", *flags, "server.c", *shared, "-o", ready / "server"))
        jobs.append((RIVALS, "clang", *flags, "-dynamiclib", "allocations.c", "-o", ready / "allocations.dylib"))
        for program, suffix in (("client", ""), ("primitives", "-primitives")):
            jobs.append((RIVALS, "clang", *flags, f"{program}.c", *shared, "-o", ready / f"openssl{suffix}"))
            jobs.append((RIVALS, "clang++", "-std=c++17", "-flto=thin", *flags, "-x", "c++", f"{program}.c", "-x", "none", *static, "-Wl,-dead_strip", "-o", ready / f"boringssl{suffix}"))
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
    start = time.monotonic()
    if checkout != ROOT:
        shutil.copytree(checkout, work / f"{name}-source", ignore=shutil.ignore_patterns(".git", ".blood", "__pycache__"))
        checkout = work / f"{name}-source"
        repeat = checkout / "bench/repeat.blood"
        if not repeat.exists() or "delay" not in repeat.read_text():
            shutil.copy(HERE / "repeat.blood", repeat)
    run(*BLOOD_BUILD, "-o", work / name, cwd=checkout)
    if {"handshake", "proof"} & {*sections}:
        run(*BLOOD_BUILD, "blood_tls.repeat.main", "-o", work / f"{name}-repeat", cwd=checkout)
    if "primitives" in sections:
        run(*BLOOD_BUILD, "blood_tls.bench.main", "-o", work / f"{name}-primitives", cwd=checkout)
        if (checkout / "bench/extra.blood").exists():
            run(*BLOOD_BUILD, "blood_tls.extra.main", "-o", work / f"{name}-extra", cwd=checkout)
    if "weight" in sections:
        folder = work / f"{name}-library"
        folder.mkdir()
        run(*BLOOD_BUILD, ".", "--emit", "cdylib", "-o", folder / "libblood_tls.dylib", cwd=checkout)
        run("rustc", "--edition", "2024", "-O", checkout / "examples/host.rs", "-L", folder, "-C", f"link-arg=-Wl,-rpath,{folder}", "-o", work / f"{name}-host")
    print(f"build {name}: {time.monotonic() - start:.0f} s", file=sys.stderr)


def certificates():
    authority = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
    site = "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n"
    tool = OPENSSL / "bin/openssl"
    curve = lambda name: ["EC", "-pkeyopt", f"ec_paramgen_curve:{name}"]
    rsa = ["RSA", "-pkeyopt", "rsa_keygen_bits:2048"]
    keys = {"p256": [curve("P-256")] * 3, "rsa": [rsa] * 3, "p384": [curve("P-384"), curve("P-384"), curve("P-256")]}
    for kind in KINDS:
        for name, signer, text, key in zip(("root", "middle", "site"), (None, "root", "middle"), (authority, authority, site), keys[kind]):
            path = work / f"{kind}-{name}"
            path.with_suffix(".ext").write_text(text)
            run(tool, "genpkey", "-algorithm", *key, "-out", f"{path}.key")
            run(tool, "req", "-new", "-key", f"{path}.key", "-subj", f"/CN={name}", "-out", f"{path}.csr")
            by = ["-CA", work / f"{kind}-{signer}.pem", "-CAkey", work / f"{kind}-{signer}.key"] if signer else ["-key", f"{path}.key"]
            run(tool, "x509", "-req", "-in", f"{path}.csr", *by, "-sha384" if kind == "p384" else "-sha256", "-extfile", f"{path}.ext", "-days", 5, "-out", f"{path}.pem")
        (work / f"{kind}-chain.pem").write_text((work / f"{kind}-site.pem").read_text() + (work / f"{kind}-middle.pem").read_text())
    public = pathlib.Path("/etc/ssl/cert.pem")
    (work / "public.pem").write_text((public.read_text() if public.exists() else "") + (work / "p256-root.pem").read_text())


class Server:
    def __init__(self):
        self.path = work / "server.log"
        self.process = subprocess.Popen([rivals / "server", str(PORT)], stdout=open(self.path, "w"), cwd=work)
        self.log = open(self.path)
        for _ in range(100):
            if self.log.readline() == "ready\n":
                return
            time.sleep(0.02)
        self.process.kill()
        sys.exit("the server did not start")

    def expect(self, client, lines):
        seen, limit = "", time.monotonic() + 2
        while seen.count("\n") < len(lines) and time.monotonic() < limit:
            seen += self.log.read()
        if seen.splitlines() != lines:
            sys.exit(f"{client}: expected {lines[:3]}, the server saw {seen.splitlines()[:3]}")


def surroundings(trust, **more):
    return {**os.environ, "HOME": str(work / "home"), "SSL_CERT_FILE": str(work / trust), "PADDING": "x" * random.randrange(4096), **more}


class Waiting:
    def __init__(self, client, command, trust):
        self.client = client
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0, env=surroundings(trust))
        for _ in range(5):
            self.shake()

    def usage(self):
        words = (ctypes.c_uint64 * 64)()
        if ctypes.CDLL(None).proc_pid_rusage(self.process.pid, 6, words) != 0:
            sys.exit(f"{self.client}: no processor counters")
        user, system, instructions, cycles, fast = (words[2 + at] for at in (0, 1, 29, 30, 38))
        return (user + system) * TICK, cycles, instructions, fast

    def shake(self):
        before = self.usage()
        self.process.stdin.write(b"\n")
        taken = self.process.stdout.readline()
        if not taken:
            sys.exit(f"{self.client}: stopped before its handshake was done")
        spent, cycles, instructions, fast = (new - old for new, old in zip(self.usage(), before))
        return int(taken) / 1e6, spent / 1e6, cycles / 1e6, instructions / 1e6, fast > 0.5 * instructions

    def close(self):
        self.process.stdin.close()
        if self.process.wait() != 0:
            sys.exit(f"{self.client}: failed")


class Fetch:
    def __init__(self, command, trust="p256-root.pem", is_measured=False, **more):
        command = [str(c) for c in (["/usr/bin/time", "-l"] if is_measured else []) + command]
        with open(work / "out", "w+") as out, open(work / "err", "w+") as err:
            start = time.perf_counter()
            pid = os.posix_spawn(command[0], command, surroundings(trust, **more), file_actions=[(os.POSIX_SPAWN_DUP2, out.fileno(), 1), (os.POSIX_SPAWN_DUP2, err.fileno(), 2), (os.POSIX_SPAWN_DUP2, err.fileno(), 9)])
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
    for _ in range(count):
        yield from random.sample(clients, len(clients))


def record(row, unit, client, value, is_fast=True):
    rows.setdefault((row, unit), {}).setdefault(client, []).append((value, is_fast))


def medians(values):
    return statistics.median(value for value, _ in values)


def batches(ours, theirs):
    for at in range(0, len(ours), ROUNDS):
        alike = [(a, b) for (a, x), (b, y) in zip(ours[at : at + ROUNDS], theirs[at : at + ROUNDS]) if x == y]
        if len(alike) >= 5:
            yield tuple(statistics.median(find(a, b) for a, b in alike) for find in (lambda a, b: a * b, lambda a, b: math.log(a / b)))


def compare(ours, theirs, unit):
    if len(ours) >= 8 * ROUNDS:
        by_calm = sorted(batches(ours, theirs))
        middles = [ratio for _, ratio in by_calm[: max(8, len(by_calm) // 4)]]
        if len(middles) < 8:
            return 1, 0, math.inf, "no difference"
        freedom, middle = len(middles) - 1, statistics.mean(middles)
        room = (2.576 + 4.92 / freedom + 10.4 / freedom**2) * statistics.stdev(middles) / math.sqrt(len(middles))
        low, high = middle - room, middle + room
    else:
        ratios = sorted(math.log(a / b) for a, _ in ours for b, _ in theirs)
        middle, count, other = statistics.median(ratios), len(ours), len(theirs)
        skipped = math.floor(count * other / 2 - 2.576 * math.sqrt(count * other * (count + other + 1) / 12)) if count > 1 else 0
        low, high = (ratios[skipped], ratios[-1 - skipped]) if skipped >= 0 else (-math.inf, math.inf)
    if unit in RISING:
        low, middle, high = -high, -middle, -low
    return math.exp(middle), math.exp(low), math.exp(high), "wins" if high < 0 else "loses" if low > 0 else "no difference"


def url(path, door=0):
    return f"https://localhost:{PORT + door}{path}"


def hybrid(client):
    return "x25519" if client == "rust-ring" else "X25519MLKEM768"


def is_browser(client):
    return client in own or client == "rust-twin"


def race(name, commands, seconds):
    door, kind = DOORS[name]
    group = "x25519" if door == ONLY_X25519 else "X25519MLKEM768"
    order, end = list(commands), time.monotonic() + seconds
    while time.monotonic() < end or len(rows[f"{name}, ms", "ms"]["blood"]) < 8 * ROUNDS:
        waiting = {client: Waiting(client, [*commands[client], url("/", door)], f"{kind}-root.pem") for client in random.sample(order, len(order))}
        for client in turns(ROUNDS, order):
            *values, is_fast = waiting[client].shake()
            for unit, value in zip(("ms", "processor ms", "M cycles"), values):
                record(f"{name}, {'cycles' if 'cycles' in unit else unit}", unit.split()[-1] if "ms" in unit else "M", client, value, is_fast)
            record(f"{name}, instructions", "M", client, values[3])
        for one in waiting.values():
            one.close()
        server.expect("handshakes", [f"{SUITES[0]} {group} full"] * (ROUNDS + 5) * len(order))


def handshake():
    doors = options.chain or list(DOORS)
    for name in doors:
        door = DOORS[name][0]
        is_plain = door == ONLY_X25519
        able = [c for c in clients if c != "rust-twin" and (is_plain or c != "rust-ring") and (c not in own or pathlib.Path(f"{programs[c]}-repeat").exists())]
        race(name, {c: [f"{programs[c]}-repeat", "0"] if c in own else [programs[c], "--serve", *(["--x25519"] if is_plain else [])] for c in able}, SECONDS / len(doors))


def proof():
    copies = {name: work / f"proof-{name}" for name in ("blood", "same", "slowed")}
    for copy in copies.values():
        shutil.copy(work / "blood-repeat", copy)
    commands = {name: [copies[name], "0"] for name in ("blood", "same")}
    probe = Waiting("blood", [*commands["blood"], url("/")], "p256-root.pem")
    delay = round(statistics.quantiles([probe.shake()[0] for _ in range(100)], n=4)[0] * 0.03 * 1e6)
    probe.close()
    server.expect("blood", [f"{SUITES[0]} X25519MLKEM768 full"] * 105)
    race("P-256 chain", {**commands, "slowed": [copies["slowed"], str(delay)]}, SECONDS)
    is_right = True
    for (row, unit), values in rows.items():
        if "instructions" in row:
            continue
        for one, other, wanted in (("blood", "same", "no difference"), ("slowed", "blood", "loses"), ("blood", "slowed", "wins")):
            ratio, low, high, verdict = compare(values[one], values[other], unit)
            is_right &= verdict == wanted
            print(f"{'ok' if verdict == wanted else 'WRONG':6}{row:28}{one} against {other}: {ratio:.3f}, {low:.3f} to {high:.3f}: {verdict}")
    print(f"slowed by {delay} ns, 3% of a handshake")
    return is_right


def first():
    with_hybrid = [c for c in clients if c != "rust-ring"]
    for client in turns(36, with_hybrid):
        done = Fetch([programs[client], url("/small"), work / "body"])
        server.expect(client, [f"{SUITES[0]} X25519MLKEM768 full"])
        [steps] = done.steps()
        record("first handshake", "ms", client, steps["tls"])
        record("first fetch, request to first byte", "ms", client, steps["first"])
        record("first fetch, start to first byte", "ms", client, sum(steps[k] for k in ("dns", "connect", "tls", "first")))
        record("whole command", "ms", client, done.wall)
    for client in turns(36, clients):
        done = Fetch([programs[client], *([] if is_browser(client) else ["--x25519"]), url("/small", ONLY_X25519), work / "body"])
        server.expect(client, [f"{SUITES[0]} x25519 full"])
        record("first handshake, server without ML-KEM", "ms", client, done.steps()[0]["tls"])
    for client in turns(36, with_hybrid):
        words = [url("/again")] if is_browser(client) else ["--resume", "--times", 2, url("/small")]
        done = Fetch([programs[client], *words, work / "body"])
        server.expect(client, [f"{SUITES[0]} X25519MLKEM768 {kind}" for kind in ("full", "resumed")])
        record("resumed handshake, second in a process", "ms", client, done.steps()[-1]["tls"])


def speed(done):
    [steps] = done.steps()
    return LARGE / 1e3 / (steps["total"] - sum(v for k, v in steps.items() if k != "total"))


def bulk():
    for client in turns(20, [c for c in clients if c in own or c == "openssl"]):
        record("32 MB without encryption", "MB/s", client, speed(Fetch([programs[client], f"http://localhost:{PORT + PLAIN}/large", work / "body"])))
    for door, suite in enumerate(SUITES):
        name = suite[4:].rsplit("_", 1)[0].replace("_", "-")
        for client in turns(20, clients):
            done = Fetch([programs[client], url("/large", door), work / "body"])
            server.expect(client, [f"{suite} {hybrid(client)} full"])
            record(f"32 MB {name}", "MB/s", client, speed(done))
            record(f"32 MB {name}, processor time", "ms", client, done.cpu)


def primitives():
    text = (HERE / "primitives.blood").read_text()
    names = ["MODULUS", "PKCS1", "PSS", "EC_KEY", "EC_SIGNATURE", "EC_KEY_384", "EC_SIGNATURE_384"]
    inputs = [re.search(rf'const {name}: str = "([0-9a-f]+)"', text)[1] for name in names]
    for client in turns(5, [c for c in clients if pathlib.Path(f"{programs[c]}-primitives").exists()]):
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
    for name, trust, count in (("one authority", "p256-root.pem", 30), ("all public authorities", "public.pem", 15)):
        for client in turns(count, clients):
            done = Fetch([programs[client], url("/small"), work / "body"], trust)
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
    for client in turns(5, clients):
        counted = work / "counted"
        counted.unlink(missing_ok=True)
        done = Fetch([programs[client], url("/small"), work / "body"], DYLD_INSERT_LIBRARIES=str(rivals / "allocations.dylib"), ALLOCATIONS=str(counted), BLOOD_PROFILE_STATS_FD="9")
        seen = re.search(r"(?:allocations |stats\.v1\t)(\d+)\s(\d+)", done.err)
        calls, size = map(int, seen.groups()) if seen else (int.from_bytes(counted.read_bytes()[at : at + 8], "little") for at in (0, 8))
        record("allocations, one fetch", "calls", client, calls)
        record("bytes allocated, one fetch", "KB", client, size / 1024)
    for client in clients:
        stripped = work / "stripped"
        shutil.copy(programs[client], stripped)
        run("strip", stripped)
        libraries = [OPENSSL / f"lib/{name}.3.dylib" for name in ("libssl", "libcrypto")] if client == "openssl" else []
        record("program, stripped", "KB", client, sum(path.stat().st_size for path in [stripped, *libraries]) / 1024)


def save(section):
    ceiling = max((medians(v) for (row, _), all in rows.items() if row == "32 MB without encryption" for v in all.values()), default=None)
    with open(RESULTS / f"{section}.csv", "w") as file:
        out = csv.DictWriter(file, FIELDS, lineterminator="\n")
        out.writeheader()
        for (row, unit), values in rows.items():
            against = {c: compare(values["blood"], v, unit) for c, v in values.items() if c != "blood"} if "blood" in values else {}
            rivalry = {c: found for c, found in against.items() if c not in own}
            for client in [c for c in clients if c in values]:
                ordered, middle = sorted(value for value, _ in values[client]), medians(values[client])
                quarter = len(ordered) // 4
                found = against.get(client, ("", "", "", ""))
                if client == "blood" and rivalry:
                    said = {verdict for *_, verdict in rivalry.values()}
                    found = (*max(rivalry.values(), key=lambda one: one[0])[:3], "loses" if "loses" in said else "wins" if said == {"wins"} else "no difference")
                is_capped = unit == "MB/s" and "encryption" not in row and middle > 0.7 * ceiling
                numbers = [f"{x:.4g}" if x < 1000 else f"{x:.0f}" for x in (middle, ordered[quarter], ordered[-1 - quarter])]
                ratios = [f"{x:.4f}" if x != "" else "" for x in found[:3]]
                out.writerow(dict(zip(FIELDS, [section, row, unit, client, len(ordered), *numbers, *ratios, found[3], "near the machine's limit" if is_capped else ""])))


def versions():
    facts = {
        "server": run(OPENSSL / "bin/openssl", "version").split("(")[0].strip() + ", encrypts each answer whole before sending it",
        "openssl": run(OPENSSL / "bin/openssl", "version").split("(")[0].strip() + ", " + ABOUT["openssl"],
        "blood": run("blood", "--version").strip() + ", " + " ".join(BLOOD_BUILD),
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


def show(chosen):
    tally = {"wins": 0, "loses": 0, "no difference": 0}
    for section in [*chosen, "versions"]:
        path = RESULTS / f"{section}.csv"
        if not path.exists():
            continue
        lines = list(csv.DictReader(open(path)))
        if section == "versions":
            print("\nVERSIONS")
            for line in lines:
                print(f"  {line['client']:12}{line['note']}")
            continue
        columns = sorted(dict.fromkeys(line["client"] for line in lines), key=lambda c: {"blood": 0, "against": 1}.get(c, 2))
        print(f"\n{section.upper()}: median, the middle half of the runs, the 99% interval of Blood's cost as a share of that client's, and whether Blood wins")
        print(f"{'':50}{'unit':>6}" + "".join(f"{c:>15}" for c in columns) + "   Blood against all rivals")
        for row, unit in dict.fromkeys((line["row"], line["unit"]) for line in lines):
            cells = {line["client"]: line for line in lines if (line["row"], line["unit"]) == (row, unit)}
            fill = lambda write: "".join(f"{write(cells[c]) if c in cells else '':>15}" for c in columns)
            mine, verdict = cells.get("blood", {}), ""
            if mine.get("ratio"):
                tally[mine["verdict"]] += 1
                verdict = f"   {mine['verdict']}, {float(mine['ratio']):.2f}"
            print(f"{row:50}{unit:>6}{fill(lambda c: short(c['median']) + ('^' if c['note'] else ''))}{verdict}")
            if any(line["low"] != line["high"] for line in cells.values()):
                print(" " * 56 + fill(lambda c: short(c["low"]) + "-" + short(c["high"])))
                print(" " * 56 + fill(lambda c: f"{float(c['from']):.3f}-{float(c['to']):.3f}" if c["ratio"] and c["client"] != "blood" else ""))
                print(" " * 56 + fill(lambda c: c["verdict"] if c["client"] != "blood" else ""))
            if row in NOTES:
                print(f"    {NOTES[row]}")
        if section == "handshake":
            print(WORK)
        if section == "bulk":
            print("  ^ above 70% of the unencrypted speed: the machine limits this number, compare processor time instead")
    print(f"\nBlood wins {tally['wins']} rows, loses {tally['loses']}, and {tally['no difference']} show no difference. It wins a row when the interval is below 1 against every rival, and loses it when it is above 1 against any.")


parser = argparse.ArgumentParser(description="Compare blood-tls with other TLS clients. Takes the benchmark lock itself.")
parser.add_argument("sections", nargs="*", help=f"{', '.join(SECTIONS + EXTRA)}; all of the first five when left out")
parser.add_argument("--against", type=pathlib.Path, help="a second Blood checkout, or a built client")
parser.add_argument("--twin", type=pathlib.Path, help="checkout of the Rust twin")
parser.add_argument("--only", nargs="+", choices=RIVAL_NAMES, default=RIVAL_NAMES, metavar="RIVAL", help=f"fewer rivals, so more turns for each and narrower intervals: {', '.join(RIVAL_NAMES)}")
parser.add_argument("--chain", action="append", choices=DOORS, help="a single row of the handshake section, which then gets the whole time")
options = parser.parse_args()
wanted = options.sections or SECTIONS
if set(wanted) - {*SECTIONS, *EXTRA}:
    parser.error("no such section")
RESULTS.mkdir(exist_ok=True)
(RESULTS / ".gitignore").write_text("*\n")
sections = [s for s in [*SECTIONS, "proof"] if s in wanted]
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
        programs.update({name: rivals / name for name in RIVAL_NAMES if name in options.only})
        if options.twin:
            programs["rust-twin"] = build_twin(options.twin.resolve(), rivals) / "twin"
        clients = list(programs)
        certificates()
        versions()
        for section in sections:
            rows = {}
            start = time.monotonic()
            with Lock("bench"):
                waited = time.monotonic() - start
                server = Server()
                answer = globals()[section]()
                server.process.kill()
                print(f"{section}: {time.monotonic() - start - waited:.0f} s, after {waited:.0f} s waiting for the lock, load {os.getloadavg()[0]:.0f} on {os.cpu_count()} cores", file=sys.stderr)
            if section == "proof":
                sys.exit(0 if answer else 1)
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
show(sections or SECTIONS)
