#!/usr/bin/env python3
import concurrent.futures, csv, os, pathlib, re, subprocess, sys, tempfile, time

if len(sys.argv) != 2:
    sys.exit("usage: bench/hard.py RATTLE_TLS_CHECKOUT")
here = pathlib.Path(__file__).resolve().parent
rust = pathlib.Path(sys.argv[1]).resolve()
CLIENTS = ["curl", "rust", "blood", "rust-safari", "blood-safari"]


def ask(client, url, body, work):
    if client == "curl":
        command = ["curl", "-s", "--http2", "--max-time", "30", "-o", body, "-w", "%{http_code}", url]
    else:
        name, _, profile = client.partition("-")
        command = [work / name, *(["--safari"] if profile else []), url, body]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=60, env={**os.environ, "HOME": str(work)})
    except subprocess.TimeoutExpired:
        return "000", "timed out"
    lines = done.stdout.strip().splitlines() or ["000"]
    return lines[-1].split(",")[-1], done.stderr.strip().splitlines()[-1] if done.stderr.strip() else ""


def site(url, work):
    rows = []
    for turn in range(2):
        for client in CLIENTS if turn == 0 else CLIENTS[::-1]:
            body = work / f"{re.sub('[^a-z0-9]', '_', url)}.{turn}.{client}"
            body.write_bytes(b"")
            code, why = ask(client, url, body, work)
            text = body.read_bytes().decode(errors="replace")
            found = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
            title = " ".join(found.group(1).split())[:80] if found else ""
            rows.append([url, turn + 1, client, code, body.stat().st_size, title, why])
            time.sleep(3)
    return rows


with tempfile.TemporaryDirectory() as folder:
    work = pathlib.Path(folder)
    subprocess.run(["rustc", "--edition", "2024", "-O", rust / "client/src/main.rs", "-o", work / "rust"], check=True, capture_output=True)
    subprocess.run(["blood", "build", "-o", work / "blood"], check=True, capture_output=True, cwd=here.parent)
    urls = (rust / "bench/hard.txt").read_text().split()
    with open(here / "hard.csv", "w") as file, concurrent.futures.ThreadPoolExecutor(len(urls)) as pool:
        out = csv.writer(file, lineterminator="\n")
        out.writerow(["url", "round", "client", "code", "bytes", "title", "error"])
        for rows in pool.map(site, urls, [work] * len(urls)):
            out.writerows(rows)
            for row in rows:
                print(*row, sep=" | ")
