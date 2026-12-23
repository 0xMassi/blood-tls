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
mod mlkem;
mod p256;
mod poly1305;
mod rsa;
mod sha1;
mod sha256;
mod sha3;
mod sha512;
mod x25519;

use std::hint::black_box;
use std::time::Instant;

const MODULUS: &str = "b2340ae5c57418cf61349a24d2b0512b51d6f0ba72687f4bf7e246a9967182847d4c2d70608eaadb23452c8defc34bd966430503d94db8332d52ca3fa4a42f10a8c2e4a0dc2e61d66bc6039b6b29e31e93159b2314bb453dd3658b81510dd0c2284cf7fa25094b23968948eee71f860f5b076f80f0449415693a54dda60409357adc77fd7a65a5955b7af6c1e967df661b2539fd86f62a936294ee15e7d2948df7c5236ad5f54d62efa62077ed87d8c4107cf8245e127ebc672f3e5baef4f57ac252c9f6fcb812e9b27708d005c02b0c3cb5c2ff0b04d08c811b596b7b0e2fb217b4f77a4e792702879d0fbbfa0d69afdd01f04588d8c98821afc446812d7e39";
const PKCS1: &str = "1e69ae32296142dd5a29a2c0ad2d672bc1ad5291b7cf46bc19b7aba9e39a801409e757c08d522d0ed5cdf2e7473ce15b7db1bea0887a735ca63a72914dce2079d575052729d612462ac32010d9ec0dc39973aebccd8dda6e4795b027b968940f23a65ec3911ebcb763ba53a3dbd87e1fc28c6f318c35f3fcc8769362c2feb749d01c55d4ec987dc0ce872ab53eddab0e162dd4895569c26e85528e1e0fe9e03ad85bb180aaaac9ba7f48729649cfe058a5c6fd456efbc697cf75fb9804ead574cb6dab7fa5683fc23d56953c500d1e139ece7ea6641f44195909ae2236a2f36318778d3b2cd9bfec8006c5cbd85f98f52a13bb0217bb37f4db22f9c3d207199c";
const PSS: &str = "93f71207967f791d820579e090fbb8ec821c6236c8f95d0bb4450a12b0cb2f0f5ff5302b8548b725e89f31b82e33e3e4b97b627dc523ea0c2289903bcdbb19c24825bf37e801ad1c1479d4d42bb2a55a664a1fa23a55f692898e3d0cd07ebe5a8b60ebcaa279d474d52bb47dbeac6684f08a4f93710c2c504816d9ec35970cf86be264ae1ba8bb87c4e59503148d779cfda0da018d95c428d3a7744e0d10871102148f4da4eca09ad86a6f1594c7666da006976b8f6dfc8c964f1a7e6dd88b5532797b4d1bba8d1ad4eb0e8865c726f9a1de08724fbf4ed8876d378e3654de4ca81b932b7e0fee758038fbe33e8127bb8a12dd86f13b345246bf2a09e1262136";
const EC_KEY: &str = "0408212fbd2cf0b405f6fb0fab0a70246a6b0dc05461149aeb8f3432ed57ba866a5516ffc97bbb733e3ea1dd3a6fa939c8691beb701bf3bda216aeb7cc295b9632";
const EC_SIGNATURE: &str = "3044022040ca2d4371b0d1b96238643d83328c8ebc29246c5905f2e9b7c75d415033cb6602201916c4b87cb4fd257213b7855f58026d244d798fbf00f439d0152550a5552cd1";
const EC_KEY_384: &str = "04b787a5433f8e7cf45cb0dd4499deddfe6d6e73286ca765ab16bed563e4eeb2b6c46a8a8c71be4657b77025838d474567aa1680faed29fa18d33baf2630822230181931cf6d6c96063f7e105d99162b74da9dd128274c600e053dbf70ae012519";
const EC_SIGNATURE_384: &str = "3064023033ea0964c67f59e69b546187607e08e006751568fbb4861a6dd809a1e5b1c90d2b8511e3d158f2af9916e359e0485d42023057ed559645ae8db3509bd48388a11ac84280a503819346bd591759ed085ade9f7880deb16e70d3cb602f8a08e373ded5";
const SEALED: &str = "742c823aa15fb35bf9c41d36c4505b59550c68cd44b7e9c29c3d33b96e44441b94196b55702845faa6fe7fecd65f298b45db953f6275064487646afe675dbd2defc431fd48257da56f778742fe6eda21476c9c0daf8d7e836d71ed8969e0fb99131fbfbf40368a2fd450d82d307f0a45b2c59ae2fa70bbfb9d9204802d472fad948764acb85d531a614922ee158e97b1fe10857e91f6eba6f5facb23986268766bb8201bb7ea1f4dc33eeb591b41b2038a2ca955750608a65f41911c7646bfffde24bcde23e65e9032a429644cb88922b83c6b9bdcab436f73ef97fc175b148ff83253b22be8caa3afaccb91320d9abaa2ff3e2a5bd520288d71438bc73de3a101b0d0f6efcc2362df3f7d2cf6ae1cf2f39f72b0d608cf34ba8f118f985cd2c37adf0c83c5cdb886556e49ad1e42fc8db8df3a04cc2b116cc70541399ed5a0482b6adb86977a511db360009ebec4dcbaa453dbc6571492739025f4f001d717b2de18a46657bef6a8a2671520e2b83a6f2dd85e2e05e4246d4c0c7e40a42458edbb646975e5f1b2465efd158dd12b92f091acbaf412385602bcffaba5f03166087d40a1315c3b4056e0f8ca2115eb9aa92c79e73d30a6f636b32664d46d724f459be802077df3b0b0c38a9bc418495b8f2fd1cf3327b35344c24bcc59899d6160614ab2ed71abd9ea0917dc3c4a909e2b06d24f19370a8e410cf0724c519a57874fb19b7bb1ceab5d0999f0e3a56a5c7dabd3efdd543f7eec62a20d8cc671801476bd00776315ce4e000aeb6ef9e56c57b37901b46fd56280a0ed56d68cfcb58afdb9dc891ff71734a9c6c758686ad734d167a9fca4187f49358204c376f620304bdea4a408251355c23a588ae0f17558b8008c4d2bc70500372def8f03685f901cc15daed4ffe93a49951b871da86b4641c79672af79da35ed0d998293efb5bef7a4cf4c38bd0eb04a04b8039fdc6b1bd69aece509055f0e105b192207e474781a28cf38ae687652d0770f1d38bbef53b8a6a56f5789349edd6ab96e6b47e8942e1b9c387697b53ae5ee33bd27524549d049b4bc34c67fdd048cf6987d94b8261a5733ff77b49efec3d2ca7b4ff4f497829be9626b1f126693b9caa17df146f09e1031ba3355b08a740be4695a887f02c2a7baf79e3eda05c4ebb101259e808561812a8571e0b03992d9372b3384701dc6bbf1b5d3595964c9d8c0275dd95590bc48da711c2339385f897c753f197db80b4fa4576e7f73090de4e40d86f254f34d93511041510cae75808cacb84dd39bc7167046455db97d94f816a9e4bfc1306c37686d9525dcb98bbb9892c69ad7e47a49bde5681e1c75c48cbaa9fd0b1f8aa8a6aa0ec30fd350ab3078d622771a1b71eb76567012fc4f4fae3dbab80a153d203aabe2a2dfdef5a822055342774b2b7b28e84efc5e706d29201a0d4e414f9e3182f1c9d2e8f9300393f86d0b49992ef8f2c0d23e64175c532fb7cd60c7be24d64fc3cc546e1c93558ee35425af6f81267335e518e852e1908e26bb56929243";

fn unhex(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..text.len() / 2 {
        out.push(u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap());
    }
    out
}

fn counting(first: u8, length: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..length {
        out.push(((first as usize + i) % 256) as u8);
    }
    out
}

fn measure(name: &str, mut op: impl FnMut(u64) -> u64) {
    let mut count = 1u64;
    let mut sink = 0u64;
    loop {
        let start = Instant::now();
        for i in 0..count {
            sink = sink.wrapping_add(op(black_box(i)));
        }
        if start.elapsed().as_nanos() > 10_000_000 {
            break;
        }
        count *= 2;
    }
    let mut best = u128::MAX;
    for _ in 0..7 {
        let start = Instant::now();
        for i in 0..count {
            sink = sink.wrapping_add(op(black_box(i)));
        }
        best = best.min(start.elapsed().as_nanos());
    }
    black_box(sink);
    println!("{name},{}", best / count as u128);
}

fn flag(is_right: bool) -> u64 {
    assert!(is_right);
    1
}

fn main() {
    let mut data = counting(0, 16384);
    let mut key: [u8; 32] = counting(1, 32).try_into().unwrap();
    let short: Vec<u8> = key[..16].to_vec();
    let mut nonce: [u8; 12] = counting(9, 12).try_into().unwrap();
    let peer = x25519::public_key(&[4; 32]);
    let peer256 = p256::public_key(&[7; 32]);
    let seed: [u8; 32] = counting(1, 32).try_into().unwrap();
    let reject: [u8; 32] = counting(101, 32).try_into().unwrap();
    let kem = mlkem::Secret::new(&seed, &reject);
    let mut sealed = unhex(SEALED);

    measure("SHA-256 16 KB", |i| {
        data[0] = i as u8;
        sha256::digest(&data)[0] as u64
    });
    measure("SHA-384 16 KB", |i| {
        data[0] = i as u8;
        sha512::digest_384(&data)[0] as u64
    });
    measure("AES-128-GCM seal 16 KB", |i| {
        nonce[0] = i as u8;
        aesgcm::seal(&short, &nonce, &[], &mut data)[0] as u64
    });
    measure("ChaCha20-Poly1305 seal 16 KB", |i| {
        nonce[0] = i as u8;
        chacha20poly1305::seal(&key, &nonce, &[], &mut data)[0] as u64
    });
    measure("X25519 shared secret", |i| {
        key[1] = i as u8;
        flag(black_box(x25519::shared_secret(&key, &peer)).is_some())
    });
    measure("P-256 shared secret", |i| {
        key[1] = i as u8;
        flag(black_box(p256::shared_secret(&key, &peer256)).is_some())
    });
    measure("ML-KEM-768 make key", |i| {
        key[1] = i as u8;
        black_box(mlkem::Secret::new(&key, &key)).public()[0] as u64
    });
    measure("ML-KEM-768 open", |i| {
        sealed[0] = i as u8;
        flag(black_box(kem.open(&sealed)).is_some())
    });
    let rsa = rsa::RsaKey::new(&unhex(MODULUS), &[1, 0, 1]).unwrap();
    let (pkcs1, pss) = (unhex(PKCS1), unhex(PSS));
    measure("RSA-2048 verify", |_| {
        flag(rsa.verify_pkcs1(hash::Hash::Sha256, b"webclaw", black_box(&pkcs1)))
    });
    measure("RSA-2048 PSS verify", |_| {
        flag(rsa.verify_pss(hash::Hash::Sha256, b"webclaw", black_box(&pss)))
    });
    let ec = ecdsa::EcKey::new(ecdsa::Curve::P256, &unhex(EC_KEY)).unwrap();
    let proof = unhex(EC_SIGNATURE);
    measure("ECDSA P-256 verify", |_| {
        flag(ec.verify(hash::Hash::Sha256, b"webclaw", black_box(&proof)))
    });
    let ec = ecdsa::EcKey::new(ecdsa::Curve::P384, &unhex(EC_KEY_384)).unwrap();
    let proof = unhex(EC_SIGNATURE_384);
    measure("ECDSA P-384 verify", |_| {
        flag(ec.verify(hash::Hash::Sha384, b"webclaw", black_box(&proof)))
    });
}
