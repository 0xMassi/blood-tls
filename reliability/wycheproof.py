#!/usr/bin/env python3
import concurrent.futures
import json
import pathlib
import subprocess
import sys
import tempfile

FILES = """
aes_gcm chacha20_poly1305
hmac_sha256 hmac_sha384 hmac_sha512 hkdf_sha256 hkdf_sha384 hkdf_sha512
x25519 ecdh_secp256r1_ecpoint ecdh_secp384r1_ecpoint
ecdsa_secp256r1_sha256 ecdsa_secp256r1_sha512
ecdsa_secp384r1_sha256 ecdsa_secp384r1_sha384 ecdsa_secp384r1_sha512
rsa_signature_2048_sha256 rsa_signature_2048_sha384 rsa_signature_2048_sha512
rsa_signature_3072_sha256 rsa_signature_3072_sha384 rsa_signature_3072_sha512
rsa_signature_4096_sha256 rsa_signature_4096_sha384 rsa_signature_4096_sha512
rsa_signature_8192_sha256 rsa_signature_8192_sha384 rsa_signature_8192_sha512
rsa_pss_2048_sha256_mgf1_0 rsa_pss_2048_sha256_mgf1_32 rsa_pss_2048_sha256_mgf1sha1_20
rsa_pss_2048_sha384_mgf1_48 rsa_pss_3072_sha256_mgf1_32 rsa_pss_4096_sha256_mgf1_32
rsa_pss_4096_sha384_mgf1_48 rsa_pss_4096_sha512_mgf1_32 rsa_pss_4096_sha512_mgf1_64 rsa_pss_misc
mlkem_768 mlkem_768_keygen_seed
""".split()
COLUMNS = ["valid ok", "invalid refused", "lenient accepted", "lenient refused", "not run", "WRONG ACCEPTS", "WRONG REFUSALS"]


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: reliability/wycheproof.py WYCHEPROOF_FOLDER")
    here = pathlib.Path(__file__).resolve().parent.parent
    vectors = pathlib.Path(sys.argv[1]) / "testvectors_v1"
    with tempfile.TemporaryDirectory() as work:
        runner = f"{work}/runner"
        subprocess.run(["blood", "build", "blood_tls.wycheproof.main", "--lto", "thin", "-o", runner], cwd=here, check=True, stdout=sys.stderr)

        def check(name):
            path = vectors / f"{name}_test.json"
            count = json.loads(path.read_text())["numberOfTests"]
            done = subprocess.run([runner, path], capture_output=True, text=True)
            return name, count, done

        with concurrent.futures.ThreadPoolExecutor(6) as pool:
            results = list(pool.map(check, FILES))
    print("| file | tests | " + " | ".join(COLUMNS) + " |")
    print("|---" * (len(COLUMNS) + 2) + "|")
    totals = [0] * 8
    is_right = True
    for name, count, done in results:
        fields = done.stdout.strip().split(",")
        if done.returncode not in (0, 1) or len(fields) != 7:
            print(f"| {name} | {count} | CRASH {done.returncode}: {done.stderr.strip()[-200:]} |")
            is_right = False
            continue
        numbers = [int(field) for field in fields[:5]] + [len(field.split()) for field in fields[5:]]
        if sum(numbers) != count:
            print(f"| {name} | {count} | COUNTED {sum(numbers)} |")
            is_right = False
        shown = [f"{number}: {' '.join(field.split()[:8])}" if number else "0" for number, field in zip(numbers[5:], fields[5:])]
        print(f"| {name} | {count} | " + " | ".join([str(number) for number in numbers[:5]] + shown) + " |")
        totals = [total + number for total, number in zip(totals, [count] + numbers)]
        is_right = is_right and numbers[5:] == [0, 0]
    print("| **total** | " + " | ".join(str(total) for total in totals) + " |")
    sys.exit(0 if is_right else 1)


main()
