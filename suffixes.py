#!/usr/bin/env python3
import hashlib, pathlib, re, sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
version = re.search(r"VERSION: (\S+)", text)[1]
print("""// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Made by suffixes.py from https://publicsuffix.org/list/public_suffix_list.dat, version """ + version + """
namespace blood_tls.cookies
""")
for name, part in zip(("REGISTRIES", "PRIVATE"), text.split("===BEGIN PRIVATE DOMAINS==="), strict=True):
    rules = [line.split()[0] for line in part.splitlines() if line.strip() and not line.startswith("//")]
    plain = [".".join(label if label.isascii() else "xn--" + label.encode("punycode").decode() for label in rule.split(".")) for rule in rules]
    hashes = sorted({int.from_bytes(hashlib.sha256(rule.encode()).digest()[:4], "big") for rule in plain if "." in rule})
    print(f"priv const {name}: [u32; {len(hashes)}] = [")
    for at in range(0, len(hashes), 12):
        print("    " + ", ".join(f"{value:#010x}" for value in hashes[at:at + 12]) + ",")
    print("]")
print("""
pub fn is_shared_suffix(domain: str) -> bool { is_registry(domain) || is_suffix(domain, PRIVATE) }

pub fn is_registry(domain: str) -> bool { is_suffix(domain, REGISTRIES) }

priv fn is_suffix(domain: str, rules: [u32]) -> bool {
    let name = without_dot(std.text.ascii_lower_str(domain))
    let .Some(dot) = (try name.find(".")).ok() else { return true }
    if is_listed(name, rules) { return true }
    is_listed("*${name[dot..name.len()]}", rules) && !is_listed("!${name}", rules)
}

fn is_exception(domain: str) -> bool { is_listed("!${without_dot(domain)}", REGISTRIES) }

fn without_dot(host: str) -> str {
    if host.ends_with(".") { std.text.from_utf8_lossy(host[0..host.len() - 1]) } else { host.clone() }
}

priv fn is_listed(rule: str, rules: [u32]) -> bool {
    let wanted = blood_tls.number(std.crypto.sha256(rule)[0..4]).to_u32()
    let low: u64 = 0
    let high = rules.len()
    while low < high {
        let middle = (low + high) / 2
        if rules[middle] == wanted { return true }
        if rules[middle] < wanted { low = middle + 1 } else { high = middle }
    }
    false
}""")
