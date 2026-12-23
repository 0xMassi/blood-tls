# blood-tls

> **Experimental research project.** This is a from-scratch TLS 1.3 + HTTP/2 client written in [Blood](https://github.com/anomalyco/blood). Nobody has audited it, it skips checks listed below, and Blood itself is pre-alpha. **Do not use it in production.**

A second experiment for **webclaw**, after [rattle-tls](https://github.com/0xMassi/rattle-tls). It ports the rattle-tls client to Blood module by module, so the two programs run the same algorithms and a benchmark compares the languages.

**Answer (2026-12-23):** on real sites you cannot tell them apart. On one machine, with the network out of the way, Blood finishes a handshake in 1.06 ms against 1.38 ms for Rust, and downloads at 142 MB/s against 191 MB/s with AES.

## Use

    blood build -o blood-tls
    ./blood-tls https://example.com/ body.html

It prints `url,dns,connect,tls,ttfb,total,status`, times in milliseconds. It follows up to 20 redirects and prints one line for each address. On failure the status is `000`, the reason goes to stderr and the exit code is 1. `SSL_CERT_FILE` replaces the system's trusted authorities.

    blood test

runs the 62 tests, which use published vectors for the cryptography and scripted servers for the protocol.

## What it does

- TLS 1.3 with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, over X25519MLKEM768, X25519 and P-256
- Certificate chains up to a trusted root: signatures, dates, usage and the site's name
- HTTP/2 with HPACK, HTTP/1.1, and brotli
- A ClientHello modelled on Chrome's, taken from rattle-tls

Sockets, DNS, gzip, deflate and zstd come from Blood's standard library. The rest is in this repo, with no third-party dependency.

## What it leaves out

rattle-tls has these and blood-tls does not:

- **Revocation.** It accepts a revoked certificate.
- Session resumption, cookies and connection reuse. Each redirect opens a new connection, and one to plain `http://` ends in an error.
- The Safari profile, and Chrome's timing of read reports on large downloads

I have not checked the cryptography for timing leaks.

## Benchmark against Rust (2026-12-23, Apple M4 Pro, Blood 0.0.20, rustc 1.94.0)

    bench/compare.py PATH_TO_RATTLE_TLS

builds both clients, runs everything below in about a minute, and writes each measurement to `bench/results.csv`. Values are medians. I ran it twice and the local numbers moved by 5% or less.

Blood checks integer overflow in release builds. Rust with `-O` does not, so the second Rust column adds `-C overflow-checks=on`, the setting Blood's own guide recommends for comparisons.

### Whole client, on one machine

| | Rust | Rust, overflow checks | Blood |
|---|---|---|---|
| handshake, ms (60 runs, P-256 certificates) | 1.38 | 1.47 | 1.06 |
| 32 MB download, AES-128-GCM, MB/s (5 runs) | 191 | 192 | 142 |
| 32 MB download, ChaCha20-Poly1305, MB/s (5 runs) | 301 | 280 | 244 |
| build time, s (3 runs) | 1.24 | 0.91 | 0.77 |
| binary, KB | 1018 | 972 | 1040 |

Do not read much into the last two rows: the Rust client has more features, and it carries its own gzip and zstd.

Each client checks two ECDSA signatures in that handshake. With timers around each step, the certificate step took 0.93 ms in Rust and 0.57 ms in Blood, and the other steps came out level or a little faster in Rust.

### Cryptography, microseconds per operation (5 runs, each the best of 7 samples)

| | Rust | Rust, overflow checks | Blood | Blood / checked Rust |
|---|---|---|---|---|
| SHA-256 16 KB | 67.9 | 68.6 | 42.5 | 0.62 |
| SHA-384 16 KB | 54.6 | 56.0 | 30.0 | 0.54 |
| AES-128-GCM seal 16 KB | 77.2 | 76.8 | 101.2 | 1.32 |
| ChaCha20-Poly1305 seal 16 KB | 47.9 | 52.6 | 53.9 | 1.03 |
| X25519 shared secret | 19.5 | 41.6 | 48.6 | 1.17 |
| P-256 shared secret | 98.5 | 108.4 | 117.4 | 1.08 |
| ML-KEM-768 make key | 32.0 | 37.1 | 36.2 | 0.98 |
| ML-KEM-768 open | 34.6 | 44.6 | 40.2 | 0.90 |
| RSA-2048 verify | 83.9 | 83.1 | 72.6 | 0.87 |
| RSA-2048 PSS verify | 88.2 | 85.2 | 74.7 | 0.88 |
| ECDSA P-256 verify | 374.7 | 385.1 | 279.6 | 0.73 |
| ECDSA P-384 verify | 724.6 | 725.3 | 652.9 | 0.90 |

Both sides are plain portable code. Neither uses the CPU's AES or SHA instructions, which production TLS libraries do.

One known difference in the source: Rust multiplies big numbers through `u128`, which Blood does not have, so the Blood version carries by hand. I suspect that and Blood's allocator explain its lead on RSA and ECDSA, but I have not tested either guess. I have not found out why Rust is slower on the two hashes. Building Rust with one codegen unit or for the native CPU did not close the gap.

### Real sites, ms, Rust / Blood (10 runs each, alternating, home connection)

| site | connect | TLS | first byte |
|---|---|---|---|
| example.com | 14.4 / 14.0 | 22.6 / 19.3 | 20.3 / 19.9 |
| www.cloudflare.com | 15.1 / 15.1 | 20.6 / 19.6 | 33.4 / 34.6 |
| github.com | 32.5 / 34.3 | 37.4 / 40.4 | 50.7 / 66.1 |
| en.wikipedia.org | 21.3 / 21.3 | 27.0 / 25.8 | 26.8 / 27.3 |
| www.google.com | 15.6 / 15.4 | 37.5 / 38.3 | 350.3 / 349.7 |
| news.ycombinator.com | 273.6 / 262.5 | 290.7 / 284.5 | 273.1 / 268.3 |
| rust-lang.org | 14.7 / 15.0 | 21.6 / 21.0 | 16.1 / 16.6 |
| httpbin.org | 114.3 / 114.8 | 125.6 / 124.4 | 114.2 / 114.4 |

The gaps change sign from site to site and between runs, so treat them as network noise. The Rust client's revocation step falls outside these three columns.

## Sites that judge the client (2026-12-23, home connection)

    bench/hard.py PATH_TO_RATTLE_TLS

asks the 18 sites from rattle-tls's `bench/hard.txt` twice with curl, the Rust client and this one, and writes `bench/hard.csv`.

Blood gets the page from the same 12 sites as Rust. Both get only a JavaScript challenge from adidas and amazon, and a refusal from etsy, g2, glassdoor and reuters. leboncoin refused each client once in this run, after many visits in the same hour.

tls.peet.ws reports the same JA4 (`t13d1517h2_8daaf6152771_cb7bf5808d99`), peetprint and HTTP/2 fingerprint for both clients. rattle-tls recorded the same three from a real Chrome 158.

## Notes on Blood 0.0.20

- The compiler wires system services such as stdout into the package's declared entry only. A second program in the same package passes `blood check`, then `blood build` stops with `unsupported generics`. `bench/compare.py` works around it by building a copy with a different entry.
- The overflow checks caught a real bug here. A certificate message shorter than its header made a length go negative, and the program stopped instead of reading on.

## License

MIT
