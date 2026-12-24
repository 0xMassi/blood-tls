package main

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func check(isRight bool) {
	if !isRight {
		panic("wrong answer")
	}
}

func run(op func(byte), count int) time.Duration {
	start := time.Now()
	for i := range count {
		op(byte(i))
	}
	return time.Since(start)
}

func measure(name string, op func(byte)) {
	count := 1
	for run(op, count) < 5*time.Millisecond {
		count *= 2
	}
	best := run(op, count)
	for range 6 {
		best = min(best, run(op, count))
	}
	fmt.Printf("%s,%.1f\n", name, float64(best.Nanoseconds())/float64(count))
}

func main() {
	if len(os.Args) != 8 {
		os.Exit(2)
	}
	var texts [7][]byte
	for i := range texts {
		texts[i] = must(hex.DecodeString(os.Args[i+1]))
	}
	data := make([]byte, 16384, 16400)
	for i := range data {
		data[i] = byte(i)
	}
	key, nonce := make([]byte, 32), make([]byte, 12)
	for i := range key {
		key[i] = byte(i + 1)
	}
	hash := sha256.Sum256([]byte("webclaw"))
	long := sha512.Sum384([]byte("webclaw"))
	seal := func(name string, box cipher.AEAD) {
		measure(name, func(salt byte) {
			nonce[0] = salt
			box.Seal(data[:0], nonce, data, nil)
		})
	}
	share := func(name string, curve ecdh.Curve) {
		mine, theirs := must(curve.GenerateKey(rand.Reader)), must(curve.GenerateKey(rand.Reader)).PublicKey()
		measure(name, func(byte) { must(mine.ECDH(theirs)) })
	}

	measure("SHA-256 16 KB", func(salt byte) {
		data[0] = salt
		sha256.Sum256(data)
	})
	measure("SHA-384 16 KB", func(salt byte) {
		data[0] = salt
		sha512.Sum384(data)
	})
	seal("AES-128-GCM seal 16 KB", must(cipher.NewGCM(must(aes.NewCipher(key[:16])))))
	seal("AES-256-GCM seal 16 KB", must(cipher.NewGCM(must(aes.NewCipher(key)))))
	seal("ChaCha20-Poly1305 seal 16 KB", must(chacha20poly1305.New(key)))
	measure("X25519 make key", func(byte) { must(ecdh.X25519().GenerateKey(rand.Reader)) })
	share("X25519 shared secret", ecdh.X25519())
	share("P-256 shared secret", ecdh.P256())
	measure("P-384 make key", func(byte) { must(ecdh.P384().GenerateKey(rand.Reader)) })
	share("P-384 shared secret", ecdh.P384())
	measure("ML-KEM-768 make key", func(byte) { must(mlkem.GenerateKey768()).EncapsulationKey().Bytes() })
	kem := must(mlkem.GenerateKey768())
	_, sealed := kem.EncapsulationKey().Encapsulate()
	measure("ML-KEM-768 open", func(salt byte) {
		sealed[0] = salt
		must(kem.Decapsulate(sealed))
	})
	public := &rsa.PublicKey{N: new(big.Int).SetBytes(texts[0]), E: 65537}
	measure("RSA-2048 verify", func(byte) { check(rsa.VerifyPKCS1v15(public, crypto.SHA256, hash[:], texts[1]) == nil) })
	measure("RSA-2048 PSS verify", func(byte) { check(rsa.VerifyPSS(public, crypto.SHA256, hash[:], texts[2], nil) == nil) })
	p256 := must(ecdsa.ParseUncompressedPublicKey(elliptic.P256(), texts[3]))
	measure("ECDSA P-256 verify", func(byte) { check(ecdsa.VerifyASN1(p256, hash[:], texts[4])) })
	p384 := must(ecdsa.ParseUncompressedPublicKey(elliptic.P384(), texts[5]))
	measure("ECDSA P-384 verify", func(byte) { check(ecdsa.VerifyASN1(p384, long[:], texts[6])) })
}
