#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#ifdef OPENSSL_IS_BORINGSSL
#include <openssl/aead.h>
#include <openssl/curve25519.h>
#include <openssl/mlkem.h>
#include <openssl/nid.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { SIZE = 16384 };
static uint8_t data[SIZE + 16], key[32], nonce[12], sealed[1088];
static const uint8_t MESSAGE[] = "webclaw";
static EVP_PKEY *rsa, *p256, *p384, *peer256, *mine256, *peer384, *mine384;
static uint8_t proofs[4][512];
static size_t proof_lengths[4];

static void check(int is_right) {
    if (is_right) return;
    ERR_print_errors_fp(stderr);
    abort();
}

static uint64_t now(void) {
    struct timespec at;
    clock_gettime(CLOCK_MONOTONIC, &at);
    return (uint64_t)at.tv_sec * 1000000000u + (uint64_t)at.tv_nsec;
}

static uint64_t run(void (*op)(uint8_t), uint64_t count) {
    uint64_t start = now();
    for (uint64_t i = 0; i < count; i++) op((uint8_t)i);
    return now() - start;
}

static void measure(const char *name, void (*op)(uint8_t)) {
    uint64_t count = 1, best = UINT64_MAX;
    while (run(op, count) < 5000000) count *= 2;
    for (int i = 0; i < 7; i++) {
        uint64_t one = run(op, count);
        if (one < best) best = one;
    }
    printf("%s,%.1f\n", name, (double)best / (double)count);
}

static size_t unhex(const char *text, uint8_t *out) {
    size_t length = strlen(text) / 2;
    for (size_t i = 0; i < length; i++) {
        unsigned value;
        check(sscanf(text + 2 * i, "%2x", &value) == 1);
        out[i] = (uint8_t)value;
    }
    return length;
}

static EVP_PKEY *read_key(const char *prefix, const char *text, const char *suffix, int is_rsa) {
    uint8_t der[512];
    size_t length = unhex(prefix, der);
    length += unhex(text, der + length);
    length += unhex(suffix, der + length);
    const uint8_t *at = der;
    EVP_PKEY *made = is_rsa ? d2i_PublicKey(EVP_PKEY_RSA, NULL, &at, (long)length) : d2i_PUBKEY(NULL, &at, (long)length);
    check(made != NULL);
    return made;
}

static void digest(const EVP_MD *kind) {
    uint8_t out[64];
    unsigned length;
    check(EVP_Digest(data, SIZE, out, &length, kind, NULL));
}
static void sha256(uint8_t salt) { data[0] = salt; digest(EVP_sha256()); }
static void sha384(uint8_t salt) { data[0] = salt; digest(EVP_sha384()); }

static void derive(EVP_PKEY *mine, EVP_PKEY *theirs) {
    uint8_t out[66];
    size_t length = sizeof out;
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new(mine, NULL);
    check(EVP_PKEY_derive_init(context) == 1 && EVP_PKEY_derive_set_peer(context, theirs) == 1 && EVP_PKEY_derive(context, out, &length) == 1);
    EVP_PKEY_CTX_free(context);
}
static void ecdh256(uint8_t salt) { (void)salt; derive(mine256, peer256); }
static void ecdh384(uint8_t salt) { (void)salt; derive(mine384, peer384); }

static void verify(EVP_PKEY *public_key, const EVP_MD *kind, int which, int is_pss) {
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    EVP_PKEY_CTX *inner;
    check(EVP_DigestVerifyInit(context, &inner, kind, NULL, public_key) == 1);
    if (is_pss) check(EVP_PKEY_CTX_set_rsa_padding(inner, RSA_PKCS1_PSS_PADDING) == 1 && EVP_PKEY_CTX_set_rsa_pss_saltlen(inner, -1) == 1);
    check(EVP_DigestVerify(context, proofs[which], proof_lengths[which], MESSAGE, 7) == 1);
    EVP_MD_CTX_free(context);
}
static void pkcs1(uint8_t salt) { (void)salt; verify(rsa, EVP_sha256(), 0, 0); }
static void pss(uint8_t salt) { (void)salt; verify(rsa, EVP_sha256(), 1, 1); }
static void ecdsa256(uint8_t salt) { (void)salt; verify(p256, EVP_sha256(), 2, 0); }
static void ecdsa384(uint8_t salt) { (void)salt; verify(p384, EVP_sha384(), 3, 0); }

static EVP_PKEY *make_ec(int kind) {
    EVP_PKEY *made = NULL;
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    check(EVP_PKEY_keygen_init(context) == 1 && EVP_PKEY_CTX_set_ec_paramgen_curve_nid(context, kind) == 1 && EVP_PKEY_keygen(context, &made) == 1);
    EVP_PKEY_CTX_free(context);
    return made;
}
static void make384(uint8_t salt) { (void)salt; EVP_PKEY_free(make_ec(NID_secp384r1)); }

#ifdef OPENSSL_IS_BORINGSSL
static EVP_AEAD_CTX *aeads[3];
static struct MLKEM768_private_key kem;
static uint8_t secret[32], public_value[32];

static void seal(int which, uint8_t salt) {
    size_t length;
    nonce[0] = salt;
    check(EVP_AEAD_CTX_seal(aeads[which], data, &length, sizeof data, nonce, 12, data, SIZE, NULL, 0));
}
static void prepare(void) {
    uint8_t encoded[MLKEM768_PUBLIC_KEY_BYTES], shared[32], other[32];
    struct MLKEM768_public_key public_key;
    MLKEM768_generate_key(encoded, NULL, &kem);
    MLKEM768_public_from_private(&public_key, &kem);
    MLKEM768_encap(sealed, shared, &public_key);
    aeads[0] = EVP_AEAD_CTX_new(EVP_aead_aes_128_gcm(), key, 16, 16);
    aeads[1] = EVP_AEAD_CTX_new(EVP_aead_aes_256_gcm(), key, 32, 16);
    aeads[2] = EVP_AEAD_CTX_new(EVP_aead_chacha20_poly1305(), key, 32, 16);
    X25519_keypair(public_value, other);
    X25519_keypair(shared, secret);
}
static void x25519(uint8_t salt) {
    uint8_t out[32];
    secret[1] = salt;
    check(X25519(out, secret, public_value));
}
static void make25519(uint8_t salt) {
    uint8_t mine[32], shown[32];
    (void)salt;
    X25519_keypair(shown, mine);
}
static void make_kem(uint8_t salt) {
    uint8_t encoded[MLKEM768_PUBLIC_KEY_BYTES];
    struct MLKEM768_private_key made;
    (void)salt;
    MLKEM768_generate_key(encoded, NULL, &made);
}
static void open_kem(uint8_t salt) {
    uint8_t shared[32];
    sealed[0] = salt;
    check(MLKEM768_decap(shared, sealed, sizeof sealed, &kem));
}
#else
static EVP_CIPHER_CTX *aeads[3];
static EVP_PKEY *kem, *mine25519, *peer25519;

static void seal(int which, uint8_t salt) {
    int length;
    nonce[0] = salt;
    check(EVP_EncryptInit_ex2(aeads[which], NULL, NULL, nonce, NULL) == 1 && EVP_EncryptUpdate(aeads[which], data, &length, data, SIZE) == 1 &&
          EVP_EncryptFinal_ex(aeads[which], data + SIZE, &length) == 1 &&
          EVP_CIPHER_CTX_ctrl(aeads[which], EVP_CTRL_AEAD_GET_TAG, 16, data + SIZE) == 1);
}
static void prepare(void) {
    const char *names[3] = {"AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305"};
    for (int i = 0; i < 3; i++) {
        aeads[i] = EVP_CIPHER_CTX_new();
        check(EVP_EncryptInit_ex2(aeads[i], EVP_CIPHER_fetch(NULL, names[i], NULL), key, nonce, NULL) == 1);
    }
    kem = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    mine25519 = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    peer25519 = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new(kem, NULL);
    uint8_t shared[32];
    size_t length = sizeof sealed, shared_length = sizeof shared;
    check(EVP_PKEY_encapsulate_init(context, NULL) == 1 && EVP_PKEY_encapsulate(context, sealed, &length, shared, &shared_length) == 1);
    EVP_PKEY_CTX_free(context);
}
static void x25519(uint8_t salt) { (void)salt; derive(mine25519, peer25519); }
static void make25519(uint8_t salt) { (void)salt; EVP_PKEY_free(EVP_PKEY_Q_keygen(NULL, NULL, "X25519")); }
static void make_kem(uint8_t salt) { (void)salt; EVP_PKEY_free(EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768")); }
static void open_kem(uint8_t salt) {
    uint8_t shared[32];
    size_t length = sizeof shared;
    sealed[0] = salt;
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new(kem, NULL);
    check(EVP_PKEY_decapsulate_init(context, NULL) == 1 && EVP_PKEY_decapsulate(context, shared, &length, sealed, sizeof sealed) == 1);
    EVP_PKEY_CTX_free(context);
}
#endif
static void aes128(uint8_t salt) { seal(0, salt); }
static void aes256(uint8_t salt) { seal(1, salt); }
static void chacha(uint8_t salt) { seal(2, salt); }

int main(int count, char **arguments) {
    if (count != 8) return 2;
    for (int i = 0; i < SIZE; i++) data[i] = (uint8_t)i;
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 12; i++) nonce[i] = (uint8_t)(i + 9);
    rsa = read_key("3082010a0282010100", arguments[1], "0203010001", 1);
    p256 = read_key("3059301306072a8648ce3d020106082a8648ce3d030107034200", arguments[4], "", 0);
    p384 = read_key("3076301006072a8648ce3d020106052b81040022036200", arguments[6], "", 0);
    const char *texts[4] = {arguments[2], arguments[3], arguments[5], arguments[7]};
    for (int i = 0; i < 4; i++) proof_lengths[i] = unhex(texts[i], proofs[i]);
    mine256 = make_ec(NID_X9_62_prime256v1);
    peer256 = make_ec(NID_X9_62_prime256v1);
    mine384 = make_ec(NID_secp384r1);
    peer384 = make_ec(NID_secp384r1);
    prepare();
    measure("SHA-256 16 KB", sha256);
    measure("SHA-384 16 KB", sha384);
    measure("AES-128-GCM seal 16 KB", aes128);
    measure("AES-256-GCM seal 16 KB", aes256);
    measure("ChaCha20-Poly1305 seal 16 KB", chacha);
    measure("X25519 make key", make25519);
    measure("X25519 shared secret", x25519);
    measure("P-256 shared secret", ecdh256);
    measure("P-384 make key", make384);
    measure("P-384 shared secret", ecdh384);
    measure("ML-KEM-768 make key", make_kem);
    measure("ML-KEM-768 open", open_kem);
    measure("RSA-2048 verify", pkcs1);
    measure("RSA-2048 PSS verify", pss);
    measure("ECDSA P-256 verify", ecdsa256);
    measure("ECDSA P-384 verify", ecdsa384);
    return 0;
}
