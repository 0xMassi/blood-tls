#!/usr/bin/env python3
import concurrent.futures
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile

BREAKS = [
    ("hpack", "hpack.blood", "    e.lowest = std.num.min(e.lowest, e.limit)\n    e.evict()", "    e.lowest = std.num.min(e.lowest, e.limit)"),
    ("certificate", "x509.blood", "    child.signed.is_by(child.bytes, c.key.of(c.bytes))", "    true"),
    ("evidence", "revocation.blood", "if !signed.is_by(src, link.key) && !is_by_delegate(signed, parts, src, link, now)? {", "if false {"),
    ("messages", "reader.blood", "    if count > r.left() { fail blood_tls.Failed { why: \"truncated message\" } }\n", ""),
    ("proof", "tls.blood", "if !is_signed(key, scheme, signed, signature, false) {", "if false {"),
    ("records", "tls.blood", "                fail blood_tls.Failed { why: \"record fails authentication\" }\n            }\n            if", "                t.input.consume(end)\n                continue\n            }\n            if"),
    ("cut records", "tls.blood", "    while t.input.len() < count { t.fill()? }", "    if t.input.len() < count { t.fill()? }"),
    ("head", "http.blood", "            is_whole = n.body.len() >= count", "            is_whole = is_closed || n.body.len() >= count"),
    ("cut head", "http.blood", "    let size = n.received.len()\n    let end = std.bytes.find_byte(", "    let size = n.received.len()\n    if n.searched > n.at { return .None }\n    let end = std.bytes.find_byte("),
    ("cut frames", "http2.blood", "if e.buffer[3] == DATA && e.buffer[4] & PADDED == 0 {", "if e.buffer[3] == DATA {"),
    ("packed", "brotli.blood", "        if length > limit - out.len() { fail blood_tls.Failed { why: \"unpacked data too long\" } }\n", ""),
    ("addresses", "http.blood", "        if byte > 32 && byte < 127 {", "        if byte > 32 {"),
    ("jar", "cookies.blood", " || !is_sound(line)", ""),
    ("limits below", "x509.blood", " && (start == 0 || name[start - 1] == 46 || base.len() > 0 && base[0] == 46)", ""),
    ("limits wildcard", "x509.blood", "    if is_any_match && name.len() > 2", "    if false && name.len() > 2"),
    ("limits first name", "x509.blood", "            if is_limited && is_inside == (tag == EXCLUDED) { return false }", "            if is_limited { return is_inside != (tag == EXCLUDED) }"),
    ("logs", "transparency.blood", "    key.verify(.Sha256, p.message, p.signature)", "    p.signature.len() > 60"),
    ("logs twice", "transparency.blood", "|| proof.is_embedded && logs.contains(proof.log) { continue }", "{ continue }"),
    ("state", "trip.blood", "    if std.crypto.sha256(inside).to_vec() != digest {", "    if false {"),
    ("sites", "cookies.blood", "domain != host && !is_same_site(host, domain)", "domain != host && is_suffix"),
    ("line feeds", "http.blood", "        if end > start && n.received[end - 1] == 13 { end -= 1 }\n", ""),
    ("redirect backslash", "http.blood", "byte == 92 && in_path", "false"),
    ("redirect dots", "http.blood", ".replace(\"%2e\", \".\")", ""),
    ("layers", "http.blood", "layers[layers.len() - 1 - i]", "layers[i]"),
    ("uploads past the window", "http2.blood", "        for level in 0..2 { e.room[level] -= (end - at).to_i64() }", "        for level in 1..2 { e.room[level] -= (end - at).to_i64() }"),
    ("uploads old window", "http2.blood", "    e.room[1] = e.start\n", ""),
    ("uploads left open", "http2.blood", "            if e.outbox.len() > 0 && !e.is_dropped { write_frame(RESET, 0, e.stream, [0, 0, 0, 8], mut e.parting) }\n", ""),
    ("pings twice", "http2.blood", "now - e.heard > QUIET && !e.is_pinging", "now - e.heard > QUIET"),
    ("sessions cipher", "tls12.blood", "cipher != offered || !hello.is_bound", "!hello.is_bound"),
    ("sessions Finished", "tls12.blood", "t.reading is .None || !std.crypto.ct_eq(reply[4..reply.len()], expected)", "t.reading is .None"),
    ("sessions unbound", "tls12.blood", "    if !hello.is_bound { t.tickets.clear() }\n", ""),
    ("sessions beside a ticket", "tls12.blood", "if t.tickets.is_empty() && !hello.is_resumed && hello", "if !hello.is_resumed && hello"),
    ("sessions in the ticket field", "hello.blood", " && !ticket.is_session { ticket.label", " { ticket.label"),
    ("sessions used twice", "tls12.blood", "t.tickets.is_empty() && may_repeat", "t.tickets.is_empty()"),
    ("sessions that never end", "tls12.blood", "            kept.life -= ticket.age / 1000\n", ""),
    ("tickets kept by Safari", "trip.blood", "if t.browser != .Chrome && !ticket.is_session { continue }", ""),
    ("tickets host", "trip.blood", "t.tickets[i].host != target.host || ", ""),
    ("tickets port", "trip.blood", " || t.tickets[i].port != target.port", ""),
    ("tickets of an old certificate", "trip.blood", " || t.trust.now >= kept.until", ""),
    ("tickets too old", "trip.blood", "if kept.ticket.age / 1000 < kept.ticket.life { return .Some(kept) }", "return .Some(kept)"),
    ("too many layers", "http.blood", "    if layers.len() > MAX_LAYERS { fail blood_tls.Failed { why: \"too many content encodings\" } }\n", ""),
    ("nothing", "reader.blood", "pub struct Reader", "pub struct Reader"),
]

SERVED = [
    ("ACCEPTS", "sized page cut politely", "http.blood", "            is_whole = n.body.len() >= count", "            is_whole = is_closed || n.body.len() >= count"),
    ("ACCEPTS", "wrong Finished", "tls.blood", "        fail blood_tls.Failed { why: \"wrong server Finished\" }\n", ""),
    ("ACCEPTS", "downgrade mark", "tls12.blood", "{ fail blood_tls.Failed { why: \"someone forced the server down to TLS 1.2\" } }", "{}"),
    ("WRONG PAGE", "1 KB chunks", "http.blood", "        n.left -= count\n", "        n.left -= count\n        if n.left == 0 && n.body.len() > 0 { n.body[0] = 0 }\n"),
    ("refuses", "honest page$", "tls.blood", "priv const MAX_CHANGES: u64 = 32", "priv const MAX_CHANGES: u64 = 0"),
    ("CRASHES", "endless handshake message", "tls.blood", "    if length > MAX_MESSAGE { fail blood_tls.Failed { why: \"handshake message too long\" } }", "    assert length <= MAX_MESSAGE"),
    ("MEMORY", "small br body", "http.blood", "blood_tls.brotli.unpack(body, MAX_BODY)?", "blood_tls.brotli.unpack(body, 6 * MAX_BODY)?"),
    ("HANGS", "endless settings", "http2.blood", "    if e.received > 2 * blood_tls.http.MAX_BODY { fail blood_tls.Failed { why: \"response too long\" } }\n", ""),
]

COUNTED = [
    ("sum past the word", "field.blood", "sub_borrow(carry, 0, borrow)", "sub_borrow(0, 0, borrow)"),
    ("fewer division steps", "field.blood", "    for _ in 0..5 * size / 2 {", "    for _ in 0..5 * size / 2 - 1 {"),
    ("window without its sign", "curve.blood", "blood_tls.field.choose(negative, blood_tls.field.subtract(blood_tls.field.zero<F>(), row.y), row.y)", "row.y"),
    ("equal points", "curve.blood", "    let (sum, h, r) = join(left, right, true)\n    if blood_tls.field.is_zero(h) && blood_tls.field.is_zero(r) { double(left) } else { sum }", "    let (sum, _, _) = join(left, right, true)\n    sum"),
    ("r + n below p", "curve.blood", "    !fits && blood_tls.field.is_zero(blood_tls.field.subtract(found, expected))", "    false"),
    ("coordinate past p", "curve.blood", "if x_fits && y_fits && blood_tls", "if y_fits && blood_tls"),
    ("point off the curve", "curve.blood", "if x_fits && y_fits && blood_tls.field.is_zero(gap) {", "if x_fits && y_fits {"),
    ("r past n", "ecdsa.blood", "if !r_fits || !s_fits ||", "if !s_fits ||"),
    ("s past n", "ecdsa.blood", "if !r_fits || !s_fits ||", "if !r_fits ||"),
    ("carry between two digits", "bignum.blood", "    wide[4] += sum\n", ""),
    ("squares counted twice", "bignum.blood", "        for i in 4..7 { wide[2 * at + i] -= own[i] }\n", ""),
    ("top digit past its size", "bignum.blood", "(if i < 5 { sum & LOW } else { sum })", "(sum & LOW)"),
    ("last digit left in", "bignum.blood", "    add_rows(mut wide[0..size], [last[3], 0, 0, 0], near)\n", ""),
    ("one correction in the division", "bignum.blood", "        while rest[size + at] > 0 || !is_less(rest", "        if rest[size + at] > 0 || !is_less(rest"),
    ("signature past n", "bignum.blood", "    if is_less(value, m.limbs) { .Some(value) } else { .None }", "    .Some(value)"),
    ("X25519 table row", "comb25519.blood", "0x385723d16c98e8c7", "0x385723d16c98e8c6"),
    ("X25519 swap mask", "x25519.blood", "std.crypto.ct_mask_u64(bit ^ last)", "std.crypto.ct_mask_u64(bit)"),
    ("X25519 zero check", "x25519.blood", "    if std.crypto.ct_is_zero_u64(shared[0] | shared[1] | shared[2] | shared[3]) == 1 { return .None }\n", ""),
    ("X25519 fewer division steps", "field25519.blood", "    for _ in 0..10 {", "    for _ in 0..9 {"),
    ("X25519 key above the prime", "field25519.blood", "    for _ in 0..2 {", "    for _ in 0..1 {"),
    ("X25519 lost carry", "field25519.blood", "    let (r0, c) = std.u64.sub_borrow(r0, (0u64 - c) & 38, 0)", "    let (r0, c) = std.u64.sub_borrow(r0, 0, 0)"),
    ("odd RSA size", "rsa.blood", "    let allowed = 0xffu8 >> spare", "    let allowed = 0xffu8"),
    ("PSS salt length", "rsa.blood", "    if block[padding - 1] != 1 { return false }", ""),
    ("forged ciphertext", "mlkem.blood", "(derived[i] & mask) | (fallback[i] & ~mask)", "derived[i]"),
    ("rounding in ML-KEM", "mlkem.blood", "((1664 - rest) >> 15)", "((1665 - rest) >> 15)"),
]

SOAKED = [
    ("files", [], "embed.blood", "                defer if !is_kept { Host.close(calls.close, calls.context, connection) }\n", ""),
    ("wrong answers", [], "http.blood", "            is_whole = n.body.len() >= count", "            is_whole = is_closed || n.body.len() >= count"),
    ("wrong answers", [], "trip.blood", "                if is_reused && steps.len() == 5 && (open.exchange.is_refused || trip.can_repeat()) { return .None }\n", ""),
    ("wrong answers", [], "embed.blood", "    out.push_str(origin)\n", ""),
    ("wrong answers", [], "trip.blood", "exchange: packed.exchange, until", "exchange: blood_tls.http2.Exchange.new(t.browser), until"),
    ("memory", [], "reliability/soak.c", "    fetch->pages++;", "    fetch->pages++;\n    static char *volatile kept;\n    kept = malloc(65536);\n    if (kept) memset(kept, 1, 65536);"),
    ("heap-use-after-free", ["--asan"], "reliability/soak.c", ".state = malloc(size)}", ".state = (char *)(uintptr_t)state}"),
    ("hangs", [], "reliability/soak.c", "    free(body);\n    blood_thread_leave();", "    for (;;) pause();\n    free(body);\n    blood_thread_leave();"),
    ("data race", ["--tsan"], "reliability/soak.c", "    if (count > 0) atomic", "    static volatile long plain;\n    plain = plain + count;\n    if (count > 0) atomic"),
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


def run(command, seconds, **options):
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True, **options) as child:
        try:
            out, err = child.communicate(timeout=seconds)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            out, err = child.communicate()
            err += f"\nPROBLEM: hangs, stopped after {seconds} seconds"
    return subprocess.CompletedProcess(command, child.returncode, out, err)


def main():
    count = sys.argv[1] if len(sys.argv) > 1 else "500"
    wanted = re.compile(sys.argv[2] if len(sys.argv) > 2 else "")
    with tempfile.TemporaryDirectory() as work:
        judge = pathlib.Path(work) / "judge"
        subprocess.run(["go", "build", "-o", judge, "."], cwd=pathlib.Path(__file__).resolve().parent / "hostile", check=True)

        def fuzz(change):
            name, *edit = change
            package, problem = broken(work, name, *edit)
            if problem:
                return f"fuzz {name}", problem
            done = run(["blood", "test", "-k", "natively", "--seeds", f"0:{count}", "--release"], 300, cwd=package)
            report = done.stdout + done.stderr
            found = re.search(r"\n  fail (.*)", report)
            if name == "nothing":
                return "fuzz nothing", "NOT CLEAN: " + report[-300:] if found or done.returncode else "caught: nothing, as it should"
            if not found:
                return f"fuzz {name}", "NOT CAUGHT" if done.returncode == 0 else f"DID NOT RUN: {report[-400:]}"
            return f"fuzz {name}", "caught: " + found[1][:180]

        def serve(numbered):
            number, (verdict, case, *edit) = numbered
            package, problem = broken(work, f"served{number}", *edit)
            if problem:
                return f"server {case}", problem
            built = run(["blood", "build", "--release", "-o", package / "client"], 300, cwd=package)
            if built.returncode:
                return f"server {case}", f"DID NOT RUN: {built.stderr[-400:]}"
            done = run([judge, "-port", str(10700 + 10 * number), "-only", case, f"broken={package / 'client'}"], 120)
            lines = done.stdout.splitlines()
            if len(lines) < 3:
                return f"server {case}", f"DID NOT RUN: {done.stderr[-400:]}"
            row = lines[2]
            return f"server {case}", f"caught: {verdict}" if row.split("|")[4].strip().startswith(verdict) else f"NOT CAUGHT: {row}"

        def count_on(numbered):
            number, (name, *edit) = numbered
            package, problem = broken(work, f"counted{number}", *edit)
            if problem:
                return f"arithmetic {name}", problem
            done = run([package / "reliability" / "arithmetic.py", "3", "1", "2"], 300)
            lines = done.stdout.splitlines()
            if lines and lines[-1] == "DISAGREE":
                return f"arithmetic {name}", "caught: " + lines[1][:60]
            return f"arithmetic {name}", "NOT CAUGHT" if done.returncode == 0 else f"DID NOT RUN: {done.stderr[-400:]}"

        def soak(numbered):
            number, (problem_wanted, flags, *edit) = numbered
            package, problem = broken(work, f"soaked{number}", *edit)
            if problem:
                return f"soak {problem_wanted} {edit[0]}", problem
            done = run([package / "reliability" / "soak.py", "12", "300", *flags], 300)
            said = [line for line in (done.stdout + done.stderr).splitlines() if "PROBLEM: " in line or "WARNING: " in line or "ERROR: " in line]
            found = [line for line in said if problem_wanted in line]
            return f"soak {problem_wanted} {edit[0]}", "caught: " + found[0] if done.returncode and found else f"NOT CAUGHT: {(done.stdout + done.stderr)[-300:]}"

        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            fuzzed = pool.map(fuzz, [one for one in BREAKS if wanted.search("fuzz " + one[0])])
            served = pool.map(serve, [one for one in enumerate(SERVED) if wanted.search("server " + one[1][1])])
            counted = pool.map(count_on, [one for one in enumerate(COUNTED) if wanted.search("arithmetic " + one[1][0])])
            soaked = pool.map(soak, [one for one in enumerate(SOAKED) if wanted.search("soak " + one[1][0])])
            results = [*fuzzed, *served, *counted, *soaked]
    for name, result in results:
        print(f"{name}: {result}")
    sys.exit(0 if all(result.startswith("caught") for _, result in results) else 1)


main()
