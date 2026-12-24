use std::hint::black_box;
use std::time::Instant;

#[cfg(feature = "aws")]
use aws_lc_rs as library;
#[cfg(all(feature = "ring", not(feature = "aws")))]
use ring as library;

use library::aead::{AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use library::rand::SystemRandom;
use library::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, RSA_PKCS1_2048_8192_SHA256, RSA_PSS_2048_8192_SHA256, UnparsedPublicKey, VerificationAlgorithm,
};
use library::{agreement, digest};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn run(op: &mut impl FnMut(u8), count: u64) -> u128 {
    let start = Instant::now();
    for i in 0..count {
        op(black_box(i as u8));
    }
    start.elapsed().as_nanos()
}

fn measure(name: &str, mut op: impl FnMut(u8)) {
    let mut count = 1;
    while run(&mut op, count) < 5_000_000 {
        count *= 2;
    }
    let best = (0..7).map(|_| run(&mut op, count)).min().unwrap();
    println!("{name},{:.1}", best as f64 / count as f64);
}

fn seal(name: &str, algorithm: &'static Algorithm, data: &mut [u8]) {
    let key: Vec<u8> = (1..=algorithm.key_len() as u8).collect();
    let key = LessSafeKey::new(UnboundKey::new(algorithm, &key).unwrap());
    let mut nonce: [u8; 12] = std::array::from_fn(|i| i as u8 + 9);
    measure(name, |salt| {
        nonce[0] = salt;
        let _ = black_box(key.seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), data).unwrap());
    });
}

fn verify(name: &str, algorithm: &'static (impl VerificationAlgorithm + 'static), key: &[u8], proof: &[u8]) {
    let key = UnparsedPublicKey::new(algorithm, key);
    #[cfg(feature = "aws")]
    let key = key.parse().unwrap();
    measure(name, |_| {
        #[cfg(feature = "aws")]
        key.verify_sig(b"webclaw", black_box(proof)).unwrap();
        #[cfg(not(feature = "aws"))]
        key.verify(b"webclaw", black_box(proof)).unwrap();
    });
}

fn make(name: &str, algorithm: &'static agreement::Algorithm) {
    let random = SystemRandom::new();
    measure(name, |_| {
        let key = agreement::EphemeralPrivateKey::generate(algorithm, &random).unwrap();
        black_box(key.compute_public_key().unwrap());
    });
}

#[cfg(feature = "aws")]
fn share(name: &str, algorithm: &'static agreement::Algorithm) {
    let mine = agreement::PrivateKey::generate(algorithm).unwrap();
    let theirs = agreement::PrivateKey::generate(algorithm).unwrap().compute_public_key().unwrap();
    measure(name, |_| {
        let theirs = agreement::UnparsedPublicKey::new(algorithm, theirs.as_ref());
        agreement::agree(&mine, theirs, (), |secret| Ok(black_box(secret[0]))).unwrap();
    });
}

#[cfg(not(feature = "aws"))]
fn share(name: &str, algorithm: &'static agreement::Algorithm) {
    let random = SystemRandom::new();
    let theirs = agreement::EphemeralPrivateKey::generate(algorithm, &random).unwrap().compute_public_key().unwrap();
    measure(name, |_| {
        let mine = agreement::EphemeralPrivateKey::generate(algorithm, &random).unwrap();
        let theirs = agreement::UnparsedPublicKey::new(algorithm, theirs.as_ref());
        agreement::agree_ephemeral(mine, &theirs, |secret| black_box(secret[0])).unwrap();
    });
}

fn main() {
    let texts: Vec<Vec<u8>> = std::env::args().skip(1).map(|text| unhex(&text)).collect();
    let [modulus, pkcs1, pss, ec, proof, ec384, proof384] = &texts[..] else { std::process::exit(2) };
    let mut data: Vec<u8> = (0..16384).map(|i| i as u8).collect();
    for (name, algorithm) in [("SHA-256 16 KB", &digest::SHA256), ("SHA-384 16 KB", &digest::SHA384)] {
        measure(name, |salt| {
            data[0] = salt;
            black_box(digest::digest(algorithm, &data));
        });
    }
    seal("AES-128-GCM seal 16 KB", &AES_128_GCM, &mut data);
    seal("AES-256-GCM seal 16 KB", &AES_256_GCM, &mut data);
    seal("ChaCha20-Poly1305 seal 16 KB", &CHACHA20_POLY1305, &mut data);
    make("X25519 make key", &agreement::X25519);
    share("X25519 shared secret", &agreement::X25519);
    share("P-256 shared secret", &agreement::ECDH_P256);
    make("P-384 make key", &agreement::ECDH_P384);
    share("P-384 shared secret", &agreement::ECDH_P384);
    #[cfg(feature = "aws")]
    {
        use library::kem::{Ciphertext, DecapsulationKey, ML_KEM_768};
        measure("ML-KEM-768 make key", |_| {
            let key = DecapsulationKey::generate(&ML_KEM_768).unwrap();
            black_box(key.encapsulation_key().unwrap().key_bytes().unwrap());
        });
        let key = DecapsulationKey::generate(&ML_KEM_768).unwrap();
        let mut sealed = key.encapsulation_key().unwrap().encapsulate().unwrap().0.as_ref().to_vec();
        measure("ML-KEM-768 open", |salt| {
            sealed[0] = salt;
            black_box(key.decapsulate(Ciphertext::from(&sealed[..])).unwrap());
        });
    }
    let rsa = [&unhex("3082010a0282010100")[..], modulus, &unhex("0203010001")].concat();
    verify("RSA-2048 verify", &RSA_PKCS1_2048_8192_SHA256, &rsa, pkcs1);
    verify("RSA-2048 PSS verify", &RSA_PSS_2048_8192_SHA256, &rsa, pss);
    verify("ECDSA P-256 verify", &ECDSA_P256_SHA256_ASN1, ec, proof);
    verify("ECDSA P-384 verify", &ECDSA_P384_SHA384_ASN1, ec384, proof384);
}
