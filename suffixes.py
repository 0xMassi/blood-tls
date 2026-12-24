#!/usr/bin/env python3
import hashlib, pathlib, re, sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
version = re.search(r"VERSION: (\S+)", text)[1]
rules = [line.split()[0] for line in text.splitlines() if line.strip() and not line.startswith("//")]
plain = [".".join(part if part.isascii() else "xn--" + part.encode("punycode").decode() for part in rule.split(".")) for rule in rules]
hashes = sorted({int.from_bytes(hashlib.sha256(rule.encode()).digest()[:4], "big") for rule in plain if "." in rule})
rows = [", ".join(f"{value:#010x}" for value in hashes[at:at + 12]) for at in range(0, len(hashes), 12)]
print("""// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Made by suffixes.py from https://publicsuffix.org/list/public_suffix_list.dat, version """ + version + """
namespace blood_tls.cookies
""")
print(f"priv const SUFFIXES: [u32; {len(hashes)}] = [")
print("\n".join(f"    {row}," for row in rows))
print("]")
print("""
pub fn is_shared_suffix(domain: str) -> bool {
    let name = std.text.ascii_lower_str(domain)
    let .Some(dot) = (try name.find(".")).ok() else { return true }
    if is_listed(name) { return true }
    is_listed("*${name[dot..name.len()]}") && !is_listed("!${name}")
}

fn is_listed(rule: str) -> bool {
    let wanted = blood_tls.number(blood_tls.sha256.digest(rule)[0..4]).to_u32()
    let low: u64 = 0
    let high = SUFFIXES.len()
    while low < high {
        let middle = (low + high) / 2
        if SUFFIXES[middle] == wanted { return true }
        if SUFFIXES[middle] < wanted { low = middle + 1 } else { high = middle }
    }
    false
}""")
