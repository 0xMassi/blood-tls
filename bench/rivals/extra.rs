#![allow(dead_code)]
mod aes;
mod aesgcm;
mod bignum;
mod chacha20;
mod chacha20poly1305;
mod der;
mod ecdsa;
mod hash;
mod hkdf;
mod hmac;
mod poly1305;
mod sha1;
mod sha256;
mod sha512;
mod x25519;

use std::hint::black_box;
use std::time::Instant;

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

fn main() {
    let mut data: Vec<u8> = (0..16384).map(|i| i as u8).collect();
    let mut key: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
    let mut nonce: [u8; 12] = std::array::from_fn(|i| i as u8 + 9);
    let mut secret: [u8; 48] = std::array::from_fn(|i| i as u8 + 1);
    let peer = ecdsa::public_key(ecdsa::Curve::P384, &[7; 48]).unwrap();
    measure("AES-256-GCM seal 16 KB", |salt| {
        nonce[0] = salt;
        black_box(aesgcm::seal(&key, &nonce, &[], &mut data));
    });
    measure("X25519 make key", |salt| {
        key[1] = salt;
        black_box(x25519::public_key(&key));
    });
    measure("P-384 make key", |salt| {
        secret[1] = salt;
        black_box(ecdsa::public_key(ecdsa::Curve::P384, &secret)).unwrap();
    });
    measure("P-384 shared secret", |salt| {
        secret[1] = salt;
        black_box(ecdsa::shared_secret(ecdsa::Curve::P384, &secret, &peer)).unwrap();
    });
}
