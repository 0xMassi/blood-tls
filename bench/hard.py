#!/usr/bin/env python3
import argparse
import concurrent.futures
import csv
import datetime
import fcntl
import html
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

LIMIT = 5
PROFILES = {"chrome": [], "safari": ["--safari"]}
WALLS = re.compile(
    r"just a moment|captcha|datadome|access denied|access to this page has been denied|pardon our interruption|px-captcha"
    r"|perimeterx|_abck|akam|challenge-platform|robot or human|are you a robot|unusual traffic|verify you are|enable javascript",
    re.I,
)

here = pathlib.Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description="Visit every site at most once with each profile and keep what came back.")
parser.add_argument("bodies", type=pathlib.Path, help="folder for the pages")
parser.add_argument("--who", required=True, help="name for the log of visits")
parser.add_argument("--only", nargs="*", default=[], metavar="HOST")
parser.add_argument("--skip", nargs="*", default=[], metavar="HOST")
parser.add_argument("--profile", choices=PROFILES, help="one profile instead of both")
parser.add_argument("--client", type=pathlib.Path, help="another program with the same arguments instead of this one")
parser.add_argument("--log", type=pathlib.Path, default=pathlib.Path.home() / ".cache/blood-tls/hard-visits.csv")
arguments = parser.parse_args()


def reserve(site):
    today = datetime.date.today().isoformat()
    with open(arguments.log, "a+") as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        file.seek(0)
        done = sum(int(row["visits"]) for row in csv.DictReader(file) if row["date"] == today and row["site"] == site)
        if done >= LIMIT:
            return False
        file.write(f"{today},{site},1,{arguments.who}\n")
    return True


def text_of(page):
    page = re.sub(r"<(script|style|noscript|svg)\b.*?</\1\s*>", " ", page, flags=re.S | re.I)
    return " ".join(html.unescape(re.sub(r"<[^>]*>", " ", page)).split())


def visit(url, work):
    site = urlsplit(url).hostname
    rows = []
    for profile, flags in PROFILES.items():
        if arguments.profile not in (None, profile):
            continue
        if not reserve(site):
            rows.append([url, profile, "", "", "", "", "", "not visited, limit of the day reached"])
            continue
        body = arguments.bodies / f"{site}.{profile}.html"
        body.write_bytes(b"")
        try:
            done = subprocess.run([work / "client", *flags, url, body], capture_output=True, text=True, timeout=60, env={**os.environ, "HOME": str(work)})
            lines, why = done.stdout.split() or ["000"], done.stderr.strip().splitlines()[-1:]
        except subprocess.TimeoutExpired:
            lines, why = ["000"], ["timed out"]
        page = body.read_bytes().decode(errors="replace")
        title = re.search(r"<title[^>]*>(.*?)</title>", page, re.S | re.I)
        title = " ".join(html.unescape(title.group(1)).split())[:80] if title else ""
        walls = " ".join(sorted({found.lower() for found in WALLS.findall(page)}))
        rows.append([url, profile, lines[-1].split(",")[-1], len(page), len(text_of(page)), title, walls, " ".join(why)])
        time.sleep(5)
    return rows


urls = [url for url in (here / "hard.txt").read_text().split() if urlsplit(url).hostname not in arguments.skip]
if arguments.only:
    urls = [url for url in urls if urlsplit(url).hostname in arguments.only]
if not urls:
    sys.exit("no site left to visit")
arguments.bodies.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory() as folder, concurrent.futures.ThreadPoolExecutor(8) as pool:
    work = pathlib.Path(folder)
    if arguments.client:
        shutil.copy(arguments.client, work / "client")
    else:
        subprocess.run(["blood", "build", "--lto", "thin", "-o", work / "client"], check=True, capture_output=True, cwd=here.parent)
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(["url", "profile", "code", "bytes", "text", "title", "marks", "error"])
    for rows in pool.map(visit, urls, [work] * len(urls)):
        out.writerows(rows)
        sys.stdout.flush()
