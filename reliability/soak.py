#!/usr/bin/env python3
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile

SIZES = {"small": 100, "big": 262144, "chunks": 262144, "move": 100, "packed": 262144, "cut": None, "bomb": None}
ORDER = ["small", "big", "chunks", "move", "small", "packed", "cut", "small"]


def main():
    flags = [one for one in sys.argv[1:] if one.startswith("--")]
    numbers = [one for one in sys.argv[1:] if not one.startswith("--")]
    seconds = numbers[0] if numbers else "60"
    rate = numbers[1] if len(numbers) > 1 else "400"
    here = pathlib.Path(__file__).resolve().parent.parent
    sanitize = {"--tsan": ["-fsanitize=thread", "-g"], "--asan": ["-fsanitize=address", "-g"]}
    with tempfile.TemporaryDirectory() as folder:
        library = "libblood_tls.dylib" if sys.platform == "darwin" else "libblood_tls.so"
        subprocess.run(["go", "build", "-o", f"{folder}/hostile", "."], cwd=here / "reliability" / "hostile", check=True)
        subprocess.run(["blood", "build", ".", *(["--release", *flags] if flags else ["--lto", "thin"]), "--emit", "cdylib", "-o", f"{folder}/{library}"], cwd=here, check=True, stdout=sys.stderr)
        extra = [word for flag in flags for word in sanitize[flag]]
        subprocess.run(
            ["clang", "-O2", "-Wall", "-Wextra", "-Werror", *extra, here / "reliability" / "soak.c", f"-L{folder}", "-lblood_tls", f"-Wl,-rpath,{folder}", "-lpthread", "-o", f"{folder}/soak"], check=True)
        server = subprocess.Popen([f"{folder}/hostile", "serve", folder], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            new, old, new_sleepy, old_sleepy, new_dying, old_dying, bad = server.stdout.readline().strip("[]\n").split()
            urls = []
            for port in (new, old):
                for name in ORDER + (["bomb"] if port == new else ["big"]):
                    urls.append(f"whttps://localhost:{port}/{name}={SIZES[name]}" if SIZES[name] else f"rhttps://localhost:{port}/{name}")
            urls += [f"rhttps://localhost:{bad}/"] * 4
            for port in (new, old, new_sleepy, old_sleepy, new_sleepy, old_sleepy):
                urls += [f"ehttps://localhost:{port}"] * 3
            urls += [f"phttps://localhost:{port}" for port in (new, old)] * 3
            urls += [f"mhttps://localhost:{port}" for port in (new_dying, old_dying)] * 3
            done = subprocess.run([f"{folder}/soak", seconds, rate, f"{folder}/root.pem", *urls], stdout=subprocess.PIPE, text=True, env={"ASAN_OPTIONS": "symbolize=0", "TSAN_OPTIONS": "symbolize=0", **os.environ}, timeout=float(seconds) + 30)
        except subprocess.TimeoutExpired:
            sys.exit("PROBLEM: hangs")
        finally:
            server.kill()
            server.wait()
    lines = [line.split() for line in done.stdout.splitlines()]
    if done.returncode or not lines or lines[-1][0] != "end":
        sys.exit(f"PROBLEM: died with {done.returncode}")
    samples = [[float(word) for word in line] for line in lines[:-2]]
    opened, reused, resumed, damaged, cut = map(int, lines[-2][1:])
    fetches, wrong, traps, received, files = map(int, lines[-1][1:])
    early = statistics.median(sample[2] for sample in samples[10:20])
    late = statistics.median(sample[2] for sample in samples[30:])
    print("| seconds | fetches | MB of memory | open files |\n|---|---|---|---|")
    for sample in samples[3::4]:
        print(f"| {sample[0]:.0f} | {sample[1]:,.0f} | {sample[2]:.0f} | {sample[3]:.0f} |")
    print(f"\n{fetches:,} fetches, {received / 1e6:,.0f} MB received, {wrong} wrong, {traps} traps, {files} files left open")
    print(f"{opened:,} connections opened, {reused:,} used again, {resumed:,} tickets, {damaged:,} states damaged, {cut:,} pages cut by the server")
    print(f"memory: median {early:.1f} MB in the second quarter, {late:.1f} MB in the last")
    problems = [name for name, isbad in (("wrong answers", wrong), ("traps", traps), ("files", files), ("memory", late > early * 1.1 + 5), ("pool", not all((reused, resumed, damaged, cut)))) if isbad]
    print("PROBLEM: " + ", ".join(problems) if problems else "flat")
    sys.exit(1 if problems else 0)


main()
