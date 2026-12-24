# blood-tls

> **Experimental research project.** This is a from-scratch TLS 1.3, TLS 1.2 and HTTP/2 client written in [Blood](https://github.com/anomalyco/blood). Nobody has audited it, it skips checks listed below, and Blood itself is pre-alpha. **Do not use it in production.**

A second experiment for **webclaw**, after [rattle-tls](https://github.com/0xMassi/rattle-tls). It began as a module-by-module port of the rattle-tls client, so a benchmark can compare the languages on the same algorithms. TLS 1.2, plain `http://`, P-384 and the library came later and exist only here.

**Answer (2026-12-24):** on real sites you cannot tell it from rattle-tls, its Rust twin. On one machine, with the network out of the way, Blood finishes every kind of handshake I measured before rustls, Go, OpenSSL and BoringSSL do, 3 to 11% ahead of the closest one, and spends 8 to 9% less processor time on a download than the best of them. It loses on small HTTP/1.1 fetches over a connection that is already open, on memory with 24 threads, and on a few pieces of cryptography. [The table](#against-rustls-go-openssl-and-boringssl-2026-12-24-apple-m4-pro) keeps every loss. In the first run, earlier the same day, Blood lost 41 of 48 rows, and its handshakes took about three times as long as the best.

## Use

    blood build --lto thin -o blood-tls
    ./blood-tls https://example.com/ body.html

`--lto thin` lets the compiler work across files. On 2026-12-24 it cut a fetch from 3,872 to 2,864 thousand instructions, and the build takes about 15 seconds. `--lto full` makes the program 4% smaller, but a handshake takes 2% longer. The speeds below without a note are from builds without it.

`--safari` as the first argument sends Safari 26.3's handshake and headers in place of Chrome's. `--total SECONDS` ends the whole run after that time, 600 seconds unless you say otherwise. A name lookup cannot be interrupted, so it may overrun.

It prints `url,dns,connect,tls,revocation,ttfb,total,status`, times in milliseconds. It follows up to 20 redirects and prints one line for each address. On failure the status is `000`, the reason goes to stderr and the exit code is 1. Revocation evidence is kept in `~/.cache/blood-tls` and used for an hour before the client asks again. Evidence older than 7 days, or 366 for an authority, is not trusted, whatever end date it gives itself. `SSL_CERT_FILE` replaces the system's trusted authorities.

    blood test

runs the 214 tests, which use published vectors for the cryptography, scripted servers for the protocol, and a recorded OpenSSL session for TLS 1.2.

    ./test_servers.sh ./blood-tls

runs 116 more cases against real OpenSSL servers: TLS 1.2 and 1.3, bad chains, revoked certificates, and forged, stale or missing revocation evidence. It needs OpenSSL 3, because its setup fails with OpenSSL 4. Both profiles pass all 116.

    reliability/handshakes.py ./blood-tls

walks 132 combinations of a handshake against OpenSSL in a few seconds: key retry, resumption, a request for a certificate, a compressed certificate, a stapled answer. OpenSSL's own log must show that each connection took the path it was meant to take. Homebrew's OpenSSL cannot compress certificates, so on macOS 12 of them are skipped and the script says so. On 2026-12-24 all 132 passed on Linux with OpenSSL 3.5, and 120 on macOS.

    git clone https://github.com/C2SP/wycheproof WYCHEPROOF_FOLDER
    reliability/wycheproof.py WYCHEPROOF_FOLDER

runs the cryptography against 40 files of Wycheproof, 10,364 cases built to catch the usual mistakes, in a few seconds. On 2026-12-24 there were no wrong accepts, no wrong refusals and no crashes. 281 cases were not run, because the client never asks for them (AES-192, SHA-1 signatures, nonces that are not 96 bits). To check the runner itself I removed six checks from the client one at a time, such as the AES tag and the test that a point is on its curve, and it caught all six.

    cd reliability/hostile && go build -o hostile . && ./hostile blood=PATH_TO_BLOOD_TLS

serves 81 answers from a server that misbehaves or is merely unusual, and checks that the client accepts the honest ones, refuses the others, and ends within 8 seconds and 256 MB. On 2026-12-24:

| of 81 cases | Blood | Rust twin | reqwest | curl | Go net/http |
|---|---|---|---|---|---|
| right | 80 | 55 | 68 | 66 | 67 |
| accepts what it should refuse | 0 | 18 | 4 | 9 | 6 |
| refuses what it should accept | 0 | 3 | 0 | 0 | 0 |
| not done in 8 seconds | 1 | 4 | 6 | 4 | 6 |
| over 256 MB | 0 | 0 | 3 | 0 | 0 |
| crashes | 0 | 1 | 0 | 0 | 0 |
| does not apply | 0 | 0 | 0 | 2 | 2 |

Read that table with care. I wrote the cases and then fixed Blood until it passed them: the first version got 53 of 79 right. The others ran with their defaults, and reqwest, Go and curl leave time limits to their caller. The machine was busy with other work: the twin took 10 seconds for two pages of 32 MB, which I count as right because it needed less than 8 on a calmer machine. One of the six for reqwest is slow too rather than endless: a page of 1 MB in chunks of one byte, 17 seconds. The case Blood still fails is a server that sends one byte a second: it ends after the 600 seconds above, not within the 8 this test allows. With `--total 5` all 81 are right.

    reliability/breaks.py 1000

breaks the client on purpose in 83 ways and checks that the fuzz tests, the hostile server or the two programs below notice. They catch all 83. It takes a few minutes, and a second argument picks some of them, such as `'^fuzz'`.

    reliability/soak.py 60

fetches from 24 threads that share a pool of kept connections, against six servers, four of which cut connections while they rest or in the middle of an answer. One kept state in 50 comes back with a bit flipped. Every answer names its own request, so a page that belongs to another one shows. On 2026-12-24, in five minutes, 120,037 fetches gave no wrong page and no crash, left no file open, and memory stayed at 82 MB.

    reliability/arithmetic.py 60

compares P-256, P-384, X25519, ML-KEM and RSA with the same calculations in Python's own integers, on random numbers and on the awkward ones near a limit. On 2026-12-24 there was no wrong answer in 511,145 cases.

## On Linux

I run it on macOS. On 2026-12-24 I also ran it on Debian 13, with Blood 0.0.22 and OpenSSL 3.5:

| | arm64 | x86-64, emulated by qemu 10 |
|---|---|---|
| `blood test` | 214 of 214 | 199 of 199, built with `BLOOD_CPU=generic` |
| `test_servers.sh`, as Chrome and as Safari | 116 of 116, twice | 116 of 116, twice |
| `test_library.py` | 133 of 133 | 126 of 126 |
| Wycheproof, 10,364 cases | none wrong | none wrong |
| `arithmetic.py` | 172,190 cases, none wrong | 145,311 cases, none wrong |
| `reliability/handshakes.py` | 132 of 132 | not run |
| `soak.py 20` | 8,040 fetches, none wrong, 22 MB | 2,040 fetches at a quarter of the rate, none wrong, 40 MB |
| the answers of the hostile server | 80 of 81 right, as on macOS | 77 of 79 right |
| the timing test below | passes, \|t\| up to 2.3 | not run: an emulator's times say nothing about a real CPU |

The x86-64 programs were built on arm64 with `--target x86_64-unknown-linux-gnu`. The second hostile answer they miss is endless HTTP/2 settings, which took more than 8 seconds in the emulator with other tests beside it and 3.4 alone. On arm64 the client never went over 99 MB there.

The x86-64 column, and on arm64 Wycheproof, `arithmetic.py` and the timing test, are from a version earlier the same day.

I have not run it on a real x86-64 machine, so I have no speeds for one and do not know whether its timing gives a secret away there. I have not run `breaks.py` on Linux.

On x86-64 Blood builds for CPUs with AVX2. On an older one the program ends at once with an illegal instruction. `BLOOD_CPU=generic blood build --lto thin -o blood-tls` makes one that runs there too: on an emulated CPU without AVX2 it fetched a real page and got no Wycheproof case wrong.

## Use it from Rust

    blood build . --lto thin --emit cdylib -o libblood_tls.dylib
    rustc --edition 2024 -O examples/host.rs -L . -C link-arg=-Wl,-rpath,@loader_path
    ./host https://example.com/ https://www.cloudflare.com/

On Linux the library is called `libblood_tls.so` and the link argument is `'link-arg=-Wl,-rpath,$ORIGIN'`.

The library exports two functions. `blood_tls_roots` turns the PEM text of the trusted authorities into bytes that the program keeps and shares between its threads, and `blood_tls_fetch` takes those bytes and does the rest. It never opens a socket. It asks the program that loaded it to open, read, write and close each connection, so DNS, private addresses, proxies and time limits stay in one place on the Rust side. `examples/host.rs` does all of that with nothing but Rust's standard library: it refuses private addresses on every redirect, stops at a total time limit, goes through an HTTP proxy, and runs 24 threads. Another thread can cancel a call: it shuts the socket down, which wakes a read that is waiting. A name lookup and a connect cannot be woken, and each ends at its own limit.

A connection can serve the next fetch to the same site. When a fetch ends well, the library hands the host a key and a few hundred bytes that describe the open connection, and asks for them back before it opens a new one. Session tickets travel the same way. The key covers the site, the browser profile, the trusted authorities and whether the public logs are checked, so a caller with other authorities never rides on a connection it would have refused. Five things are the host's job:

- Add to the key every rule of yours that decides whether a connection may be opened. The library never sees them. `examples/host.rs` adds the proxy and whether private addresses are allowed: without the second, a fetch that must refuse a private address would be handed a connection another fetch had opened to it.
- Add an identity to the key if two callers must look like strangers. Cookies and headers never stay with a connection, but the site can tell that two requests came over the same one.
- Keep those bytes in memory only. They hold the keys of the connection.
- When the kept bytes do not fit the room the library offers, return minus their length and keep them. The library asks again with enough room. It offers 4096 bytes at first.
- Close the connection after the number of seconds that comes with it, 0 for no limit. Browsers do: Chrome after 300 over HTTP/1.1 and never over HTTP/2, Safari after 29 and 240.

A connection signed in with NTLM or Negotiate is never shared. On a local server the second fetch takes 0.2 ms instead of 1.8, and with 25 ms of delay each way it takes 55 ms instead of 111.

The caller passes the prepared authorities, the redirect limit, and any extra request headers. `Authorization` and cookies are dropped when a redirect leaves the site, and cookies given for an https address never go out over http. `Referer` shrinks to its origin for another origin and is dropped from https to http. An `Origin` you give becomes `null` when a redirect leaves the site. Other extra headers go along everywhere, to other sites and from https to http too, as a browser does with them. If one holds a secret, such as `X-Api-Key`, set the redirect limit to 1 and follow redirects yourself.

If Blood code fails one of its own checks, that is a trap: the call stops there and returns 0, and the process carries on. The library gets no chance to tidy up, so three things are left to the host. Right after a call that returns 0, on the same thread, ask `blood_cdylib_last_trap()`. If it is not 0:

- Treat the fetch as failed. `blood_last_trap_msg()` says what happened, and `failed` was not called.
- Close every connection that this call opened or took from the pool and has not handed back through `keep` or `close`. In a test, each trap left one socket open.
- Never put such a connection or its state back in the pool. What was handed over through `keep` before the trap is whole and can stay.

`examples/host.rs` does all three: the sockets of a call belong to that call and close with it. A Rust thread must call `blood_thread_leave` before it ends, or it leaves 1 MB behind.

    ./test_library.py

builds both halves and runs 133 cases against local servers in a few seconds.

As a library it checks revocation only when the server staples the answer. The command line also asks the authority.

## What it does

- TLS 1.3 with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, over X25519MLKEM768, X25519, P-256 and P-384
- TLS 1.2 with the same three ciphers over X25519, P-256 and P-384
- Servers that ask for a client certificate, which get an empty answer as Chrome gives
- Plain `http://`, with `Secure` cookies held back
- Addresses in place of names, IPv4 and IPv6, as in `https://[::1]:8443/`
- Certificate chains up to a trusted root: signatures, dates, usage and the site's name
- Revocation, for every certificate below the root: the answer the server staples, then the authority's list, then a question to its OCSP responder. If none of them settles it, the connection fails, unless the certificate names no source and lives a week or less.
- Certificate Transparency: a certificate from a public authority must be in enough public logs, by Chrome's rules. That takes about 0.08 ms with two proofs and 0.12 with three, after the handshake and before the request. The command line always asks for it, in the library it is a flag. The list of logs is built in, dated 2026-12-23. Run `./update_logs.py` and build again at least every 70 days: after that the check is off, as in Chrome. The command line says so, the library does not.
- Authorities limited to certain host names
- HTTP/2 with HPACK, HTTP/1.1, and brotli
- Cookies, carried from one redirect to the next and forgotten at exit. A site cannot set one for a domain that strangers share, such as `co.uk` or `github.io`, and the `__Host-` and `__Secure-` names keep their promise. The list of those is built in, dated 2026-12-23, and `./suffixes.py public_suffix_list.dat > suffixes.blood` renews it from [the published file](https://publicsuffix.org/list/public_suffix_list.dat).
- As Chrome, a shorter handshake when a redirect returns to a site it has just left, with the session ticket that site gave, in TLS 1.3 and 1.2, or the session's id in TLS 1.2. As Safari, only the id, and each one once.
- As Chrome, a PING behind the request when an HTTP/2 connection has been quiet for ten seconds. If nothing comes back for ten more, the request goes out again on a new connection. That includes a POST, so a server that did get the first one can run it twice.
- As Chrome, one connection for all redirects on the same site: from my connection a hop on httpbin.org takes 107 ms, against 360 ms on a new connection
- The ClientHello, HTTP/2 settings and headers of Chrome 158, tested against recordings of the real browser (see below), or of Safari 26.3, tested against recordings of the network code Safari uses

Sockets, DNS, gzip, deflate, zstd, and since 2026-12-24 the ciphers and hashes come from Blood's standard library. X25519 did too for a few hours, and is now this repo's own: a shared secret takes 12.4 us in place of 18.0, a public key 4.2 in place of 5.2 (old and new alternating, busy machine). The rest is in this repo, with no third-party dependency.

## What it leaves out

- Older TLS 1.2 ciphers (CBC and RSA key exchange), which it refuses.
- Request bodies from the command line, which sends only GET. The library also sends HEAD, POST, PUT, PATCH and DELETE.
- Connections kept open between two runs of the command. Only the library keeps them.
- Sending a POST or PATCH again when a kept connection is reset before any answer. Chrome does it. Here the call fails and says so, because the server may already have acted on the first one.
- Profiles other than Chrome and Safari.
- Authorities limited to something other than host names, such as an organisation, which it refuses rather than checks.

    blood build blood_tls.timing.main --lto thin -o timing && ./timing

times each operation that holds a secret, on one fixed secret and on random ones, and fails if a t-test can tell them apart (|t| above 4.5). On 2026-12-24 the old code failed for P-384, P-256 and ML-KEM, with |t| up to 1593. The new code stays below 2 (measured on this Mac only). That is a test, not a proof.

## Faster downloads (2026-12-24, Apple M4 Pro, Blood 0.0.22)

The ciphers and hashes were plain portable code in this repo. They now come from Blood's standard library, which uses the CPU's AES and SHA instructions, and records are decrypted straight into the page. A 64 MB download from a server on the same machine, 9 runs each, alternating:

| MB/s | before | after |
|---|---|---|
| AES-128-GCM | 123 | 1791 |
| ChaCha20-Poly1305 | 247 | 1076 |

The binary grew from 1251 to 1365 KB. Handshakes did not change.

A page sent in HTTP/1.1 chunks used to be read again from the start after every record, so any server could stall the client: 16 MB in 16 KB chunks took 7.24 s and 51 MB of memory. It now takes 0.05 s and 21 MB.

The standard library checks an AES tag before it decrypts. For ChaCha20 it decrypts while it checks, and wipes the result if the tag is wrong. The caller never sees it either way.

On a CPU without AES instructions the standard library falls back to portable code. I read its source, and it does not look up memory by secret values. On 2026-12-24 I ran it on an emulated x86-64 CPU with the AES, carry-less multiply and SHA instructions switched off: no wrong answer in the 10,364 Wycheproof cases, and all 116 server cases pass. I have not timed it.

## Against rustls, Go, OpenSSL and BoringSSL (2026-12-24, Apple M4 Pro)

    bench/scoreboard.py

builds a small client on each library, takes turns between them against the same local server, and checks in the server's own log that every run used the cipher and key exchange it claims.

To repeat it you need a Mac with Apple silicon, Blood 0.0.22, Rust, Go 1.27, CMake, Xcode's command line tools and Homebrew's `openssl@3`. The script does not run on Linux.

    git clone https://github.com/0xMassi/blood-tls && cd blood-tls
    bench/scoreboard.py handshake
    bench/scoreboard.py

The second command measures the handshakes, the third all five parts. The first run also downloads BoringSSL at a pinned commit and builds the rivals, which it keeps in `~/.cache/blood-tls/rivals`. After that a part takes about 90 seconds. Close other programs first: a busy machine widens the intervals. If Homebrew is not in `/opt/homebrew`, set `OPENSSL3` to the folder of its `openssl@3`. `bench/scoreboard.py show` prints the last results again, with a note under each row on how it was measured.

Counted over all 85 rows, Blood wins 47, loses 24, and 14 are level. It wins a row only when it beats every rival there, and loses it when any rival beats it, so the many small variants of one loss each count. `bench/scoreboard.csv` has all of them with their intervals. They come from one afternoon on a machine with other work on it, at load 5 to 9 on 12 cores. Runs at load 13 to 25 gave the same handshake winners, with shares of the time within 0.03. "Level" means that the 99% interval includes 1.00.

### Handshakes

Blood's time as a share of that rival's, so below 1.00 Blood is ahead. In brackets is the share of processor cycles, with connecting and closing. Each is the middle of its 99% interval.

| certificate chain | Blood, ms | rustls, aws-lc | rustls, ring | Go | OpenSSL | BoringSSL |
|---|---|---|---|---|---|---|
| P-256 | 0.37 | 0.90 (0.86) | | 0.71 (0.54) | 0.63 (0.50) | 0.86 (0.78) |
| P-384 authority | 0.46 | 0.89 (0.85) | | 0.43 (0.33) | 0.53 (0.43) | 0.57 (0.48) |
| P-256, server without ML-KEM | 0.29 | 0.94 (0.93) | 0.94 (0.93) | 0.79 (0.66) | 0.67 (0.56) | 0.90 (0.85) |
| RSA-2048 | 0.64 | 0.97 (0.92) | | 0.82 (0.49) | 0.80 (0.50) | 0.95 (0.83) |
| P-256, resumed | 0.19 | 0.93 (0.87) | | 0.52 (0.32) | 0.65 (0.47) | 0.92 (0.87) |

Blood wins every row, in time and in cycles, and no interval reaches 1.00. RSA-2048 is the closest one: there it needs 14% more instructions than aws-lc and still fewer cycles.

In the full handshakes all clients check the same three signatures and use the same key exchange, and the server's log confirms it. They are built with link-time optimization, apart from Go and Homebrew's OpenSSL. ring has no ML-KEM, so it is only in one row. Blood sends Chrome's hello, which is larger, and makes the ML-KEM key even where the server cannot use it. On a public site Blood's command also checks the public logs, which no rival does and this does not count.

`bench/scoreboard.py proof` tests the method: a copy of Blood must come out level with itself, and a copy slowed by 3% must lose.

### Everything else

Medians. Blood wins a row in bold.

| | Blood | rustls, aws-lc | rustls, ring | Go | OpenSSL | BoringSSL |
|---|---|---|---|---|---|---|
| **first handshake of a process, ms** | 0.44 | 20.8 | | 0.67 | 0.85 | 0.55 |
| start of the program to first handshake, ms | 3.84 | 24.3 | | 5.9 | 6.4 | 3.87 |
| **AES-128-GCM download, thousand cycles per MB** | 1170 | 1282 | 1410 | 2017 | 1301 | 1298 |
| **AES-256-GCM download, thousand cycles per MB** | 1205 | 1326 | 1421 | 2034 | 1329 | 1312 |
| **ChaCha20-Poly1305 download, thousand cycles per MB** | 2467 | 2813 | 2811 | 4917 | 2681 | 2765 |
| **AES-128-GCM download, MB/s** | 2864 | 2505 | 2558 | 2652 | 2448 | 2453 |
| **ChaCha20-Poly1305 download, MB/s** | 1596 | 1405 | 1402 | 953 | 1476 | 1430 |
| **ECDSA P-256 verify, us** | 24.2 | 26.6 | 29.4 | 36.1 | 34.4 | 26.6 |
| **ECDSA P-384 verify, us** | 90.6 | 106 | 380 | 325 | 211 | 243 |
| RSA-2048 verify, us | 10.4 | 7.8 | 11.2 | 24.0 | 9.8 | 7.7 |
| **X25519 make key, us** | 4.16 | 5.8 | 7.7 | 22.6 | 16.6 | 6.8 |
| **X25519 shared secret, us** | 12.2 | 12.6 | 18.1 | 22.5 | 19.2 | 17.0 |
| **ML-KEM-768 make key, us** | 6.4 | 9.0 | | 30.1 | 23.8 | 8.4 |
| **ML-KEM-768 open, us** | 6.1 | 8.5 | | 32.9 | 24.7 | 6.8 |
| P-256 shared secret, us | 23.8 | 21.4 | 26.0 | 26.6 | 28.6 | 24.9 |
| P-384 shared secret, us | 83.5 | 74.3 | 198 | 230 | 160 | 223 |
| P-384 make key, us | 84.8 | 30.0 | 198 | 71.8 | 73.4 | 204 |
| SHA-256, 16 KB, us | 6.5 | 5.4 | 5.4 | 5.4 | 5.5 | 5.4 |
| memory, one fetch, KB | 1392 | 1488 | 1200 | 4417 | 2416 | 1216 |
| program, stripped, KB | 1571 | 2772 | 1348 | 7837 | 5681 | 1540 |

aws-lc spends about 20 ms seeding its random generator once per process, which its first handshake pays for.

With 24 threads, through `examples/host.rs`:

| | Blood | rustls, aws-lc | Go | OpenSSL | BoringSSL |
|---|---|---|---|---|---|
| **processor time per fetch, full handshakes, us** | 346 | 388 | 771 | 666 | 430 |
| processor time per fetch, resumed, us | 251 | 255 | 720 | 420 | 263 |
| processor time per fetch, open connection, us | 32.8 | 21.5 | 39.7 | 20.7 | 20.5 |
| **the same over HTTP/2, us** | 37.8 | | 74.9 | | |
| memory, full handshakes, KB | 5504 | 4208 | 14233 | 5984 | 3464 |

The losses that matter most are here. On a connection that is already open Blood spends about 50% more processor time than rustls, OpenSSL and BoringSSL over HTTP/1.1, and up to twice their instructions, although every client writes the same fourteen header lines. Over HTTP/2 it takes half of what Go does. About half of the extra memory over BoringSSL is what Blood's runtime keeps for each thread.

## Benchmark against Rust (2026-12-23, Apple M4 Pro, Blood 0.0.20, rustc 1.94.0)

These numbers are from before the change above, when both clients used their own portable ciphers.

    bench/compare.py PATH_TO_RATTLE_TLS

builds both clients, runs everything below in about a minute, and writes each measurement to `bench/results.csv`. Values are medians. I ran it five times while the client grew, and the handshake and download numbers moved by 5% or less. A sixth run, after TLS 1.2 and the library went in, gave 1.12 ms, 142 MB/s and 246 MB/s, and a binary of 1235 KB.

On 2026-12-24 I moved from Blood 0.0.20 to 0.0.22, after building the same source with both and alternating their runs. ChaCha20 downloads went from 227 to 259 MB/s and AES ones from 126 to 135 (9 runs each). Handshakes (100 runs) and the cryptography below (5 runs) stayed within 2%, apart from X25519, which got 5% faster. The binary grew from 1235 to 1251 KB. The machine was busier than the day before, so compare those numbers only with each other.

Blood checks integer overflow in release builds. Rust with `-O` does not, so the second Rust column adds `-C overflow-checks=on`, the setting Blood's own guide recommends for comparisons.

### Whole client, on one machine

| | Rust | Rust, overflow checks | Blood |
|---|---|---|---|
| handshake, ms (60 runs, P-256 certificates) | 1.39 | 1.48 | 1.11 |
| 32 MB download, AES-128-GCM, MB/s (5 runs) | 193 | 194 | 141 |
| 32 MB download, ChaCha20-Poly1305, MB/s (5 runs) | 304 | 282 | 248 |
| build time, s (3 runs) | 1.21 | 0.90 | 0.83 |
| binary, KB | 1018 | 972 | 1170 |

Do not read much into the last two rows: the Rust client carries its own gzip and zstd, and Blood takes them from its standard library.

Each client checks two ECDSA signatures in that handshake. With timers around each step, the certificate step took 0.93 ms in Rust and 0.57 ms in Blood, and the other steps came out level or a little faster in Rust.

### Cryptography, microseconds per operation (5 runs, each the best of 7 samples)

| | Rust | Rust, overflow checks | Blood | Blood / checked Rust |
|---|---|---|---|---|
| SHA-256 16 KB | 68.4 | 68.0 | 42.4 | 0.62 |
| SHA-384 16 KB | 55.4 | 56.3 | 29.8 | 0.53 |
| AES-128-GCM seal 16 KB | 77.4 | 77.8 | 101.2 | 1.30 |
| ChaCha20-Poly1305 seal 16 KB | 48.9 | 52.7 | 53.7 | 1.02 |
| X25519 shared secret | 18.8 | 40.7 | 49.0 | 1.20 |
| P-256 shared secret | 98.8 | 105.7 | 116.7 | 1.10 |
| ML-KEM-768 make key | 31.4 | 37.0 | 36.3 | 0.98 |
| ML-KEM-768 open | 34.7 | 42.1 | 39.8 | 0.95 |
| RSA-2048 verify | 86.1 | 83.7 | 72.0 | 0.86 |
| RSA-2048 PSS verify | 86.7 | 86.5 | 73.9 | 0.85 |
| ECDSA P-256 verify | 366.5 | 371.8 | 280.7 | 0.76 |
| ECDSA P-384 verify | 696.1 | 715.2 | 638.5 | 0.89 |

On that day both sides were plain portable code, without the CPU's AES and SHA instructions.

One known difference in the source: Rust multiplies big numbers through `u128`. Blood has no `u128`, so it multiplies with `std.u64.mul_wide` and adds the carries itself. I suspect that and Blood's allocator explain its lead on RSA and ECDSA, but I have not tested either guess. I have not found out why Rust is slower on the two hashes. Building Rust with one codegen unit or for the native CPU did not close the gap.

### Real sites, ms, Rust / Blood (10 runs each, alternating, home connection)

| site | connect | TLS | first byte |
|---|---|---|---|
| example.com | 13.5 / 14.5 | 21.6 / 21.5 | 21.7 / 20.9 |
| www.cloudflare.com | 13.8 / 14.0 | 17.8 / 18.4 | 39.6 / 30.9 |
| github.com | 32.3 / 31.9 | 38.3 / 35.4 | 48.6 / 62.5 |
| en.wikipedia.org | 20.8 / 21.7 | 26.5 / 27.6 | 26.9 / 27.9 |
| www.google.com | 14.9 / 15.4 | 36.8 / 35.3 | 349.4 / 349.7 |
| news.ycombinator.com | 235.2 / 230.2 | 262.4 / 268.8 | 236.8 / 227.8 |
| rust-lang.org | 14.5 / 14.4 | 22.1 / 21.0 | 16.7 / 16.9 |
| httpbin.org | 112.4 / 112.8 | 124.5 / 124.6 | 112.4 / 112.6 |

Treat the gaps as network noise. The widest, GitHub's first byte, went away when I asked GitHub alone, 24 times with each client: 61.4 against 62.7 ms. The revocation step falls outside these three columns. The first visit to a site pays 75 to 310 ms for it on my connection, and later visits 2 to 8 ms.

## Against a real Chrome (2026-12-24)

    FIRST_PORT=14400 bench/chrome/capture.sh SEEN ./blood-tls
    python3 bench/chrome/compare.py bench/chrome/chrome-158 SEEN

plays visits recorded from Chrome 158 in about 4 seconds: a plain page, a key retry, redirects to the same site and to another, resumed sessions, changed header tables and a 20 MB download. All 36 checks come out the same. They cover the hello with its extensions sorted (Chrome shuffles them), the number, size and order of the records, the requests after decryption, and the reports of what the client has read. Changing one thing in the client, such as the header order or a window size by one byte, makes checks fail.

    KEPT=1 FIRST_PORT=14400 bench/chrome/capture.sh SEEN ./host --threads 1 --allow-private
    python3 bench/chrome/compare.py bench/chrome/chrome-158-kept SEEN

does the same through the library for a visitor who comes back: on an open connection, after twelve quiet seconds, with a server that has gone silent, and on new connections resumed in three ways. All 24 checks come out the same.

The recordings come from rattle-tls, except the download. The old one depended on how the bytes happened to arrive, so I recorded it again from Chrome 158.0.8127.108 with a server that pauses between frames. Chrome's own reports still varied: I made three recordings and kept the one where every read was even, which is what this client does every time.

## A survey of 965 sites (home connection)

I asked for one page from each site in webclaw's `targets_1000.txt`, 24 at a time, through the library called from Rust.

| | asked | answered | no answer |
|---|---|---|---|
| 2026-12-23, before TLS 1.2, P-384, client certificate requests and `http://` | 965 | 904 | 61 |
| 2026-12-23, with them | 965 | 958 | 7 |
| 2026-12-24 | 963 | 957 | 6 |

On the 24th I left out leboncoin, which refuses my address, and reuters, which had had its five visits. Four of the six have no DNS record. The other two gave curl no answer either. Five more failed at first, because `examples/host.rs` read the list of authorities that came with macOS, which lacks three newer ones. It now looks for Homebrew's list first, as the command line does, and all five answered. Of the 963, 336 offer HTTP/3 in their answer.

The next paragraph is about the survey of the 23rd.

An answer is not always the page: 66 were 403 and 39 were 404. I compared the refusals with webclaw's current client. Four sites opened for it and not for this one as Chrome: Docker Hub, Gartner, Wikiloc and Apartment Therapy. As Safari this client opened three of them, all but Gartner. A headless Chrome 158 on the same machine ended on a block page at three as well, all but Wikiloc. webclaw's client presents itself as Chrome 145, and those sites let that through.

## Sites that judge the client (2026-12-24, home connection)

    bench/hard.py FOLDER_FOR_PAGES --who NAME

asks the 18 sites in `bench/hard.txt` once as Chrome and once as Safari. It counts the visits and stops at five per site per day. `--client PATH` sends another program instead. `bench/hard.csv` has the results for this client and rattle-tls, judged by reading the pages, because a refusal often comes with status 200.

| site | as Chrome | as Safari |
|---|---|---|
| bestbuy, chatgpt, crunchbase, indeed, instagram, linkedin, nike, ticketmaster, walmart, zalando, zillow | page | page |
| glassdoor | wants JavaScript | page |
| adidas, amazon, etsy, g2, reuters | wants JavaScript | wants JavaScript |

That is 11 of 17 as Chrome and 12 of 17 as Safari. rattle-tls got the same pages, except that it did not ask reuters as Safari. The day before, reuters gave its page to both clients as Safari. leboncoin was not asked: after dozens of visits on 2026-12-23 it refuses every client from my address.

**A better TLS layer will not open adidas, amazon, etsy or g2.** I also tried them as Firefox and as Safari on iOS, and none of them opened. The first two want a browser that runs their JavaScript. rattle-tls recorded etsy and g2 refusing a real Chrome as well.

tls.peet.ws reports the same JA4, peetprint and HTTP/2 fingerprint for the Rust and Blood clients, in both profiles. rattle-tls recorded the Chrome ones (JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`) from a real Chrome 158.

## Notes on Blood

- Blood 0.0.20 refused to build a second program in the same package that uses a system service such as stdout: `blood check` passed and `blood build` stopped with `unsupported generics`. Blood 0.0.22 builds it. `bench/compare.py` still builds a copy with a different entry.
- The overflow checks caught a real bug here. A certificate message shorter than its header made a length go negative, and the program stopped instead of reading on.

## License

MIT. Two files hold data from others: `suffixes.blood` is made from the Public Suffix List, under the MPL 2.0 as its header says, and `dictionary.blood` is the dictionary of [brotli](https://github.com/google/brotli/blob/master/LICENSE), copyright the Brotli Authors, also MIT.
