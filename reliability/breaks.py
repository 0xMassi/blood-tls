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

SERVED = [
    ("ACCEPTS", "sized page cut politely", "http.blood", "            is_whole = n.body.len() >= count", "            is_whole = is_closed || n.body.len() >= count"),
    ("ACCEPTS", "wrong Finished", "tls.blood", "        fail blood_tls.Failed { why: \"wrong server Finished\" }\n", ""),
    ("ACCEPTS", "downgrade mark", "tls12.blood", "{ fail blood_tls.Failed { why: \"someone forced the server down to TLS 1.2\" } }", "{}"),
    ("WRONG PAGE", "1 KB chunks", "http.blood", "        n.left -= count\n", "        n.left -= count\n        if n.left == 0 && n.body.len() > 0 { n.body[0] = 0 }\n"),
    ("refuses", "honest page$", "tls.blood", "            if t.version != .Old { continue }", "            if t.version != .Old { fail blood_tls.Failed { why: \"broken\" } }"),
    ("CRASHES", "endless handshake message", "tls.blood", "    if length > MAX_MESSAGE { fail blood_tls.Failed { why: \"handshake message too long\" } }", "    assert length <= MAX_MESSAGE"),
    ("MEMORY", "small br body", "http.blood", "blood_tls.brotli.unpack(body, MAX_BODY)?", "blood_tls.brotli.unpack(body, 6 * MAX_BODY)?"),
    ("HANGS", "endless settings", "http2.blood", "    if e.received > 2 * blood_tls.http.MAX_BODY { fail blood_tls.Failed { why: \"response too long\" } }\n", ""),
]


def broken(work, name, file, before, after):
    here = pathlib.Path(__file__).resolve().parent.parent
    package = pathlib.Path(work) / name
    shutil.copytree(here, package, ignore=shutil.ignore_patterns(".git", ".blood"))
    text = (package / file).read_text()
    if text.count(before) != 1:
        return package, f"NOT APPLIED: {text.count(before)} places in {file}"
    (package / file).write_text(text.replace(before, after))
    return package, None


def main():
    count = sys.argv[1] if len(sys.argv) > 1 else "500"
    with tempfile.TemporaryDirectory() as work:
        judge = pathlib.Path(work) / "judge"
        subprocess.run(["go", "build", "-o", judge, "."], cwd=pathlib.Path(__file__).resolve().parent / "hostile", check=True)

        def fuzz(change):
            name, *edit = change
            package, problem = broken(work, name, *edit)
            if problem:
                return f"fuzz {name}", problem
            done = subprocess.run(
                ["blood", "test", "-k", "natively", "--seeds", f"0:{count}", "--release"], cwd=package, capture_output=True, text=True)
            report = done.stdout + done.stderr
            found = re.search(r"\n  fail (.*)", report)
            if not found:
                return f"fuzz {name}", "NOT CAUGHT" if done.returncode == 0 else f"DID NOT RUN: {report[-400:]}"
            return f"fuzz {name}", "caught: " + found[1][:180]

        def serve(numbered):
            number, (verdict, case, *edit) = numbered
            package, problem = broken(work, f"served{number}", *edit)
            if problem:
                return f"server {case}", problem
            built = subprocess.run(["blood", "build", "--release", "-o", package / "client"], cwd=package, capture_output=True, text=True)
            if built.returncode:
                return f"server {case}", f"DID NOT RUN: {built.stderr[-400:]}"
            done = subprocess.run(
                [judge, "-port", str(28500 + 10 * number), "-only", case, f"broken={package / 'client'}"], capture_output=True, text=True)
            row = done.stdout.splitlines()[2]
            return f"server {case}", f"caught: {verdict}" if row.split("|")[4].strip().startswith(verdict) else f"NOT CAUGHT: {row}"

        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            fuzzed = pool.map(fuzz, BREAKS)
            served = pool.map(serve, enumerate(SERVED))
            results = [*fuzzed, *served]
    for name, result in results:
        print(f"{name}: {result}")
    sys.exit(0 if all(result.startswith("caught") for _, result in results) else 1)


main()
