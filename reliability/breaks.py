#!/usr/bin/env python3
import concurrent.futures
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

BREAKS = [
    ("hpack", "hpack.blood", "    e.lowest = std.num.min(e.lowest, limit)\n    e.evict()", "    e.lowest = std.num.min(e.lowest, limit)"),
    ("certificate", "x509.blood", "    child.signed.is_by(child.bytes, c.key.of(c.bytes))", "    true"),
    ("evidence", "revocation.blood", "if !signed.is_by(src, link.key) && !is_by_delegate(signed, parts, src, link, now)? {", "if false {"),
    ("messages", "reader.blood", "    if count > r.left() { fail blood_tls.Failed { why: \"truncated message\" } }\n", ""),
    ("proof", "tls.blood", "if !is_signed(key, scheme, signed, signature, false) {", "if false {"),
    ("records", "tls.blood", "                fail blood_tls.Failed { why: \"record fails authentication\" }\n            }\n            kind = 0", "                t.input.consume(end)\n                continue\n            }\n            kind = 0"),
    ("cut records", "tls.blood", "    while t.input.len() < count { t.fill()? }", "    if t.input.len() < count { t.fill()? }"),
    ("head", "http.blood", "            is_whole = n.body.len() >= count", "            is_whole = is_closed || n.body.len() >= count"),
    ("cut head", "http.blood", "    n.searched = std.num.max(from, size - std.num.min(size, wanted.len() - 1))", "    n.searched = size"),
    ("cut frames", "http2.blood", "if e.buffer[3] == DATA && e.buffer[4] & PADDED == 0 {", "if e.buffer[3] == DATA {"),
    ("packed", "brotli.blood", "        if length > limit - out.len() { fail blood_tls.Failed { why: \"unpacked data too long\" } }\n", ""),
    ("addresses", "http.blood", "        if byte > 32 && byte < 127 {", "        if byte > 32 {"),
    ("jar", "cookies.blood", " || !is_printable(line)", ""),
]


def main():
    here = pathlib.Path(__file__).resolve().parent.parent
    count = sys.argv[1] if len(sys.argv) > 1 else "500"
    with tempfile.TemporaryDirectory() as work:

        def attempt(change):
            name, file, before, after = change
            package = pathlib.Path(work) / name
            shutil.copytree(here, package, ignore=shutil.ignore_patterns(".git", ".blood"))
            text = (package / file).read_text()
            if text.count(before) != 1:
                return name, f"NOT APPLIED: {text.count(before)} places in {file}"
            (package / file).write_text(text.replace(before, after))
            done = subprocess.run(
                ["blood", "test", "-k", "natively", "--seeds", f"0:{count}", "--release"], cwd=package, capture_output=True, text=True)
            report = done.stdout + done.stderr
            found = re.search(r"\n  fail (.*)", report)
            if not found:
                return name, "NOT CAUGHT" if done.returncode == 0 else f"DID NOT RUN: {report[-400:]}"
            return name, "caught: " + found[1][:180]

        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            results = list(pool.map(attempt, BREAKS))
    for name, result in results:
        print(f"{name}: {result}")
    sys.exit(0 if all(result.startswith("caught") for _, result in results) else 1)


main()
