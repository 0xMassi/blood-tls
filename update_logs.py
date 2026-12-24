#!/usr/bin/env python3
import base64
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor

LISTS = "https://www.gstatic.com/ct/log_list/v3/"
ROOTS = [
    "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.certs?format=TEXT",
    "https://curl.se/ca/cacert.pem",
]
SIGNER = "f1d8b68e50210d8e73d9a3e97f571773c52d7f28c0b1a71beee81d8562e6fd85"
POINT = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")


def fetch(url):
    return urllib.request.urlopen(url, timeout=60).read()


def openssl(*arguments, given=None):
    return subprocess.run(["openssl", *arguments], input=given, capture_output=True)


def seconds(text):
    return int(datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


def is_signed(text, signature, signer):
    key = openssl("pkey", "-pubin", "-outform", "der", given=signer).stdout
    if hashlib.sha256(key).hexdigest() != SIGNER:
        return False
    with tempfile.TemporaryDirectory() as folder:
        for name, content in (("text", text), ("signature", signature), ("signer", signer)):
            with open(f"{folder}/{name}", "wb") as file:
                file.write(content)
        return openssl("dgst", "-sha256", "-verify", f"{folder}/signer", "-signature", f"{folder}/signature", f"{folder}/text").returncode == 0


def fingerprint(certificate):
    key = openssl("x509", "-pubkey", "-noout", given=certificate).stdout
    return hashlib.sha256(openssl("pkey", "-pubin", "-outform", "der", given=key).stdout).digest()[:8]


def literal(content):
    return 'b"' + "".join(f"\\x{byte:02x}" for byte in content) + '"'


with ThreadPoolExecutor(8) as pool:
    names = [LISTS + name for name in ("log_list.json", "log_list.sig", "log_list_pubkey.pem")]
    text, signature, signer, chrome, mozilla = pool.map(fetch, names + ROOTS)
    if not is_signed(text, signature, signer):
        sys.exit("the list of logs is not signed by Google")
    certificates = re.findall(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", base64.b64decode(chrome) + mozilla, re.S)
    roots = sorted(set(pool.map(fingerprint, certificates)))

listed = json.loads(text)
born = seconds(listed["log_list_timestamp"])
logs = []
for number, operator in enumerate(listed["operators"]):
    for log in operator.get("logs", []) + operator.get("tiled_logs", []):
        state = next(iter(log["state"]))
        if state not in ("qualified", "usable", "readonly", "retired") or seconds(log["temporal_interval"]["end_exclusive"]) < born:
            continue
        key = base64.b64decode(log["key"])
        if key[:27] != POINT or len(key) != 91 or "previous_operators" in log:
            sys.exit(f"cannot use {log['description']}")
        retired = seconds(log["state"][state]["timestamp"]) if state == "retired" else 0
        logs.append((hashlib.sha256(key).digest()[:8], key[27:], number, retired))
if len(logs) < 20 or len({log[0] for log in logs}) != len(logs) or len(roots) < 80:
    sys.exit("the lists make no sense")

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs.blood"), "w") as file:
    file.write(f"""namespace blood_tls.logs

pub const BORN: i64 = {born}
pub const IDS: [u8; {8 * len(logs)}] = {literal(b"".join(log[0] for log in logs))}
pub const KEYS: [u8; {64 * len(logs)}] = {literal(b"".join(log[1] for log in logs))}
pub const OPERATORS: [u8; {len(logs)}] = {literal(bytes(log[2] for log in logs))}
pub const RETIRED: [i64; {len(logs)}] = [{", ".join(str(log[3]) for log in logs)}]
pub const ROOTS: [u8; {8 * len(roots)}] = {literal(b"".join(roots))}
""")
print(f"{listed['log_list_timestamp']}: {len(logs)} logs, {len(roots)} public roots, {81 * len(logs) + 8 * len(roots)} bytes")
