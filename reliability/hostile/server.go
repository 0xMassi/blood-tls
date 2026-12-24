package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	changeCipher = 20
	alert        = 21
	handshake    = 22
	data         = 23
)

type site struct {
	key   *ecdsa.PrivateKey
	chain [][]byte
	root  []byte
}

func newSite() *site {
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "hostile root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	rootBytes, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	must(err)
	leafBytes, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, rootKey)
	must(err)
	return &site{key: key, chain: [][]byte{leafBytes}, root: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootBytes})}
}

type half struct {
	secret []byte
	aead   cipher.AEAD
	iv     []byte
	count  uint64
}

func label(secret []byte, name string, context []byte, size int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(size))
	info = append(info, prefixed(1, []byte("tls13 "+name))...)
	info = append(info, prefixed(1, context)...)
	out, err := hkdf.Expand(sha256.New, secret, string(info), size)
	if err != nil {
		panic(err)
	}
	return out
}

func newHalf(secret []byte) *half {
	block, _ := aes.NewCipher(label(secret, "key", nil, 16))
	aead, _ := cipher.NewGCM(block)
	return &half{secret: secret, aead: aead, iv: label(secret, "iv", nil, 12)}
}

func (h *half) nonce() []byte {
	out := append([]byte(nil), h.iv...)
	for i := range 8 {
		out[4+i] ^= byte(h.count >> (56 - 8*i))
	}
	h.count++
	return out
}

func (h *half) next() *half { return newHalf(label(h.secret, "traffic upd", nil, 32)) }

func (h *half) seal(kind byte, content []byte) []byte {
	inner := append(append([]byte(nil), content...), kind)
	header := []byte{data, 3, 3, byte((len(inner) + 16) >> 8), byte(len(inner) + 16)}
	return h.aead.Seal(header, h.nonce(), inner, header)
}

func prefixed(width int, body []byte) []byte {
	out := make([]byte, width, width+len(body))
	for i := range width {
		out[i] = byte(len(body) >> (8 * (width - 1 - i)))
	}
	return append(out, body...)
}

func message(kind byte, body []byte) []byte { return append([]byte{kind}, prefixed(3, body)...) }

func extension(kind int, body []byte) []byte {
	return append([]byte{byte(kind >> 8), byte(kind)}, prefixed(2, body)...)
}

type session struct {
	site       *site
	play       *play
	turn       int
	conn       net.Conn
	hello      []byte
	random     []byte
	id         []byte
	shares     map[int][]byte
	alpn       []string
	transcript []byte
	out        *half
	in         *half
	inNext     []byte
	left       int
	sent       int

	lock        sync.Mutex
	arrived     *sync.Cond
	request     []byte
	isClosed    bool
	alertCode   int
	isSkipped   bool
	hasFollowed bool
	frameLimit  int
	groups      []int
	kinds       []byte
}

var errCut = errors.New("cut")

func (s *session) raw(bytes []byte) error {
	if s.left >= 0 && s.sent+len(bytes) > s.left {
		bytes = bytes[:max(0, s.left-s.sent)]
		s.conn.Write(bytes)
		s.sent += len(bytes)
		return errCut
	}
	s.sent += len(bytes)
	_, err := s.conn.Write(bytes)
	return err
}

func (s *session) record(kind byte, content []byte) error {
	if s.out == nil {
		return s.raw(append([]byte{kind, 3, 3, byte(len(content) >> 8), byte(len(content))}, content...))
	}
	return s.raw(s.out.seal(kind, content))
}

func (s *session) write(content []byte) error {
	var batch []byte
	for len(content) > 0 {
		size := min(16384, len(content))
		batch = append(batch, s.out.seal(data, content[:size])...)
		content = content[size:]
		if len(batch) > 1<<18 || len(content) == 0 {
			if err := s.raw(batch); err != nil {
				return err
			}
			batch = batch[:0]
		}
	}
	return nil
}

func (s *session) flood(kind byte, content []byte) error {
	for {
		var batch []byte
		for range 500 {
			batch = append(batch, s.out.seal(kind, content)...)
		}
		if err := s.raw(batch); err != nil {
			return err
		}
	}
}

func (s *session) readRecord() (byte, []byte, error) {
	header := make([]byte, 5)
	if _, err := readFull(s.conn, header); err != nil {
		return 0, nil, err
	}
	body := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := readFull(s.conn, body); err != nil {
		return 0, nil, err
	}
	if s.in == nil || header[0] != data {
		return header[0], body, nil
	}
	plain, err := s.in.aead.Open(nil, s.in.nonce(), body, header)
	if err != nil {
		return 0, nil, err
	}
	for len(plain) > 0 && plain[len(plain)-1] == 0 {
		plain = plain[:len(plain)-1]
	}
	if len(plain) == 0 {
		return 0, nil, errors.New("no type")
	}
	return plain[len(plain)-1], plain[:len(plain)-1], nil
}

func readFull(conn net.Conn, into []byte) (int, error) {
	at := 0
	for at < len(into) {
		n, err := conn.Read(into[at:])
		at += n
		if err != nil {
			return at, err
		}
	}
	return at, nil
}

func (s *session) listen() {
	for {
		kind, body, err := s.readRecord()
		s.lock.Lock()
		if err != nil {
			s.isClosed = true
			s.arrived.Broadcast()
			s.lock.Unlock()
			return
		}
		s.kinds = append(s.kinds, kind)
		switch kind {
		case alert:
			if len(body) == 2 {
				s.alertCode = int(body[1])
			}
		case handshake:
			for len(body) >= 4 {
				size := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
				s.kinds = append(s.kinds, 100+body[0])
				if body[0] == 20 && s.inNext != nil {
					s.in, s.inNext = newHalf(s.inNext), nil
				}
				if body[0] == 24 && s.in != nil {
					s.in = s.in.next()
				}
				body = body[min(len(body), 4+size):]
			}
		case data:
			s.request = append(s.request, body...)
		}
		s.arrived.Broadcast()
		s.lock.Unlock()
	}
}

func (s *session) await(isReady func() bool) bool {
	s.lock.Lock()
	defer s.lock.Unlock()
	for !isReady() {
		if s.isClosed {
			return false
		}
		s.arrived.Wait()
	}
	return true
}

func (s *session) saw(kind byte) func() bool {
	return func() bool {
		for _, one := range s.kinds {
			if one == kind {
				return true
			}
		}
		return false
	}
}

func (s *session) readHello() error {
	var hello []byte
	for len(hello) < 4 || len(hello) < 4+(int(hello[1])<<16|int(hello[2])<<8|int(hello[3])) {
		kind, body, err := s.readRecord()
		if err != nil {
			return err
		}
		if kind == changeCipher {
			continue
		}
		if kind != handshake {
			return errors.New("no hello")
		}
		hello = append(hello, body...)
	}
	s.hello = hello
	s.random = hello[6:38]
	at := 38
	s.id = hello[at+1 : at+1+int(hello[at])]
	at += 1 + len(s.id)
	at += 2 + int(binary.BigEndian.Uint16(hello[at:]))
	at += 1 + int(hello[at])
	at += 2
	s.shares = map[int][]byte{}
	for at < len(hello) {
		kind := int(binary.BigEndian.Uint16(hello[at:]))
		body := hello[at+4 : at+4+int(binary.BigEndian.Uint16(hello[at+2:]))]
		at += 4 + len(body)
		if kind == 16 {
			for list := body[2:]; len(list) > 0; list = list[1+int(list[0]):] {
				s.alpn = append(s.alpn, string(list[1:1+int(list[0])]))
			}
		}
		if kind == 10 {
			for list := body[2:]; len(list) > 1; list = list[2:] {
				s.groups = append(s.groups, int(binary.BigEndian.Uint16(list)))
			}
		}
		if kind == 51 {
			for list := body[2:]; len(list) > 0; {
				size := int(binary.BigEndian.Uint16(list[2:]))
				s.shares[int(binary.BigEndian.Uint16(list))] = list[4 : 4+size]
				list = list[4+size:]
			}
		}
	}
	return nil
}

func (s *session) offers(protocol string) bool {
	for _, one := range s.alpn {
		if one == protocol {
			return true
		}
	}
	return false
}

func (s *session) seen() []byte {
	out := sha256.Sum256(s.transcript)
	return out[:]
}

func extract(salt, secret []byte) []byte {
	out, err := hkdf.Extract(sha256.New, secret, salt)
	if err != nil {
		panic(err)
	}
	return out
}

func (s *session) agree() (int, []byte, []byte, error) {
	group, curve, theirs := 29, ecdh.X25519(), s.shares[29]
	var share, secret []byte
	if theirs == nil && s.shares[23] != nil {
		group, curve, theirs = 23, ecdh.P256(), s.shares[23]
	}
	if theirs == nil && s.shares[24] != nil {
		group, curve, theirs = 24, ecdh.P384(), s.shares[24]
	}
	if hybrid := s.shares[0x11ec]; theirs == nil && len(hybrid) == 1216 {
		sealer, err := mlkem.NewEncapsulationKey768(hybrid[:1184])
		if err != nil {
			return 0, nil, nil, err
		}
		secret, share = sealer.Encapsulate()
		group, theirs = 0x11ec, hybrid[1184:]
	}
	if theirs == nil {
		return 0, nil, nil, errors.New("no key share")
	}
	ours, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return 0, nil, nil, err
	}
	point, err := curve.NewPublicKey(theirs)
	if err != nil {
		return 0, nil, nil, err
	}
	shared, err := ours.ECDH(point)
	return group, append(share, ours.PublicKey().Bytes()...), append(secret, shared...), err
}

func (s *session) serverHello(random []byte, suite uint16, extensions []byte) []byte {
	body := append([]byte{3, 3}, random...)
	body = append(body, prefixed(1, s.id)...)
	body = binary.BigEndian.AppendUint16(body, suite)
	body = append(body, 0)
	return message(2, append(body, prefixed(2, extensions)...))
}

func (s *session) certificate() []byte {
	var list []byte
	for _, one := range s.site.chain {
		list = append(list, prefixed(3, one)...)
		list = append(list, 0, 0)
	}
	return message(11, append([]byte{0}, prefixed(3, list)...))
}

func (s *session) greet() error {
	if err := s.readHello(); err != nil {
		return err
	}
	s.transcript = append([]byte(nil), s.hello...)
	group, share, shared, err := s.agree()
	if err != nil {
		return err
	}
	random := make([]byte, 32)
	rand.Read(random)
	extensions := extension(43, []byte{3, 4})
	extensions = append(extensions, extension(51, append([]byte{byte(group >> 8), byte(group)}, prefixed(2, share)...))...)
	extensions = append(extensions, s.play.greeting...)
	hello := s.serverHello(random, 0x1301, extensions)
	s.transcript = append(s.transcript, hello...)
	if err := s.pieces(hello); err != nil {
		return err
	}
	if err := s.raw([]byte{changeCipher, 3, 3, 0, 1, 1}); err != nil {
		return err
	}
	empty := sha256.Sum256(nil)
	early := extract(nil, make([]byte, 32))
	secret := extract(label(early, "derived", empty[:], 32), shared)
	client, server := label(secret, "c hs traffic", s.seen(), 32), label(secret, "s hs traffic", s.seen(), 32)
	s.out, s.in = newHalf(server), newHalf(client)
	order := s.play.order
	if order == "" {
		order = "ECVF"
	}
	var joined []byte
	for _, step := range order {
		next := s.step(step, server)
		if next == nil {
			if err := s.play.between(s); err != nil {
				return err
			}
			continue
		}
		if s.play.pieces < 0 {
			joined = append(joined, next...)
		} else if err := s.pieces(next); err != nil {
			return err
		}
	}
	if joined != nil {
		if err := s.record(handshake, joined); err != nil {
			return err
		}
	}
	master := extract(label(secret, "derived", empty[:], 32), make([]byte, 32))
	s.lock.Lock()
	s.inNext = label(master, "c ap traffic", s.seen(), 32)
	s.lock.Unlock()
	s.out = newHalf(label(master, "s ap traffic", s.seen(), 32))
	return nil
}

func (s *session) pieces(whole []byte) error {
	if s.play.pieces <= 0 {
		return s.record(handshake, whole)
	}
	for len(whole) > 0 {
		size := min(s.play.pieces, len(whole))
		if err := s.record(handshake, whole[:size]); err != nil {
			return err
		}
		whole = whole[size:]
	}
	return nil
}

func (s *session) step(which rune, secret []byte) []byte {
	var out []byte
	switch which {
	case 'E':
		var list []byte
		if s.offers(s.protocol()) {
			list = extension(16, prefixed(2, prefixed(1, []byte(s.protocol()))))
		}
		out = message(8, prefixed(2, append(list, s.play.extensions...)))
	case 'C':
		out = s.certificate()
	case 'V':
		signed := make([]byte, 64)
		for i := range signed {
			signed[i] = 32
		}
		signed = append(signed, "TLS 1.3, server CertificateVerify\x00"...)
		digest := sha256.Sum256(append(signed, s.seen()...))
		if s.play.flips == "V" {
			digest[0] ^= 1
		}
		proof, err := ecdsa.SignASN1(rand.Reader, s.site.key, digest[:])
		if err != nil {
			panic(err)
		}
		out = message(15, append([]byte{4, 3}, prefixed(2, proof)...))
	case 'F':
		mac := hmac.New(sha256.New, label(secret, "finished", nil, 32))
		mac.Write(s.seen())
		body := mac.Sum(nil)
		if s.play.flips == "F" {
			body[0] ^= 1
		}
		out = message(20, body)
	default:
		return nil
	}
	s.transcript = append(s.transcript, out...)
	return out
}

func (s *session) protocol() string {
	if s.play.isHTTP2 {
		return "h2"
	}
	return "http/1.1"
}

func (s *session) downgrade(tail string, size int) error {
	if err := s.readHello(); err != nil {
		return err
	}
	random := make([]byte, 32)
	rand.Read(random)
	copy(random[24:], tail)
	s.id = bytes.Repeat(random[:1], size)
	hello := s.serverHello(random, 0xc02b, append(extension(0xff01, []byte{0}), extension(23, nil)...))
	ours, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	params := append([]byte{3, 0, 29}, prefixed(1, ours.PublicKey().Bytes())...)
	digest := sha256.Sum256(append(append(append([]byte(nil), s.random...), random...), params...))
	proof, err := ecdsa.SignASN1(rand.Reader, s.site.key, digest[:])
	if err != nil {
		return err
	}
	for _, one := range [][]byte{
		hello, message(11, prefixed(3, prefixed(3, s.site.chain[0]))),
		message(12, append(append(params, 4, 3), prefixed(2, proof)...)), message(14, nil),
	} {
		if err := s.record(handshake, one); err != nil {
			return err
		}
	}
	go s.listen()
	s.await(s.saw(116))
	return nil
}

func (s *session) again(times int, isSent bool) error {
	if err := s.readHello(); err != nil {
		return err
	}
	at := slices.IndexFunc(s.groups, func(group int) bool { return (s.shares[group] != nil) == isSent && group&0x0f0f != 0x0a0a })
	if at < 0 {
		s.isSkipped = true
		return errors.New("no such group")
	}
	random := sha256.Sum256([]byte("HelloRetryRequest"))
	group := binary.BigEndian.AppendUint16(nil, uint16(s.groups[at]))
	hello := s.serverHello(random[:], 0x1301, append(extension(43, []byte{3, 4}), extension(51, group)...))
	for range times {
		if err := s.record(handshake, hello); err != nil {
			return err
		}
	}
	for range times {
		if err := s.readHello(); err != nil {
			return err
		}
	}
	s.hasFollowed = true
	return nil
}
