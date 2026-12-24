package main

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
	"sync"
	"time"
)

type wish int

const (
	page wish = iota
	refuse
	whole
	bounded
)

type play struct {
	name       string
	rfc        string
	wish       wish
	isHTTP     bool
	isHTTP2    bool
	coding     string
	body       string
	bytes      int
	turns      int
	pieces     int
	order      string
	flips      string
	greeting   []byte
	extensions []byte
	start      func(*session) error
	between    func(*session) error
	reply      func(*session) error
}

const hello = "hello from the hostile server\n"

func (s *session) answer(text string) error {
	if err := s.write([]byte(text)); err != nil {
		return err
	}
	return s.goodbye()
}

func (s *session) long(size int) error {
	page := "HTTP/1.1 200 OK\r\nContent-Length: 30\r\nX-A: "
	page += strings.Repeat("a", size-len(page)-4-len(s.play.body)) + "\r\n\r\n" + s.play.body
	if err := s.record(data, []byte(page)); err != nil {
		return err
	}
	return s.goodbye()
}

func (s *session) goodbye() error { return s.record(alert, []byte{1, 0}) }

func sized(body string) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

func honest(s *session) error {
	if s.play.isHTTP2 {
		return s.frames(s.head("content-length", fmt.Sprint(len(s.play.body))), s.last(s.play.body))
	}
	return s.answer(sized(s.play.body))
}

func text(reply string) func(*session) error {
	return func(s *session) error { return s.answer(reply) }
}

func inject(kind byte, content []byte) func(*session) error {
	return func(s *session) error {
		if err := s.record(kind, content); err != nil {
			return err
		}
		return honest(s)
	}
}

func endless(kind byte, content []byte) func(*session) error {
	return func(s *session) error { return s.flood(kind, content) }
}

func update(ask byte) func(*session) error {
	return func(s *session) error {
		reply := sized(s.play.body)
		half := len(reply) / 2
		if err := s.write([]byte(reply[:half])); err != nil {
			return err
		}
		if err := s.record(handshake, message(24, []byte{ask})); err != nil {
			return err
		}
		s.out = s.out.next()
		return s.answer(reply[half:])
	}
}

func cut(reply string) func(*session) error {
	return func(s *session) error {
		size := min(len(reply), s.turn*len(reply)/s.play.turns)
		return s.write([]byte(reply[:size]))
	}
}

func politeCut(reply string) func(*session) error {
	return func(s *session) error {
		s.write([]byte(reply[:s.turn*len(reply)/s.play.turns]))
		return s.goodbye()
	}
}

func chunks(body string, size int) string {
	var out strings.Builder
	out.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
	for len(body) > 0 {
		count := min(size, len(body))
		fmt.Fprintf(&out, "%x\r\n%s\r\n", count, body[:count])
		body = body[count:]
	}
	out.WriteString("0\r\n\r\n")
	return out.String()
}

func drip(s *session) error {
	if err := s.write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")); err != nil {
		return err
	}
	for {
		if err := s.write([]byte("x")); err != nil {
			return err
		}
		time.Sleep(time.Second)
	}
}

func frame(kind, flags byte, stream uint32, body []byte) []byte {
	out := []byte{byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body)), kind, flags}
	return append(binary.BigEndian.AppendUint32(out, stream), body...)
}

func literal(name, value string) []byte {
	out := []byte{0}
	for _, one := range []string{name, value} {
		if len(one) < 127 {
			out = append(out, byte(len(one)))
		} else {
			out = append(out, 127)
			left := len(one) - 127
			for ; left > 127; left >>= 7 {
				out = append(out, byte(left)|128)
			}
			out = append(out, byte(left))
		}
		out = append(out, one...)
	}
	return out
}

func (s *session) stream() uint32 {
	stream := uint32(1)
	s.await(func() bool {
		rest := s.request[min(24, len(s.request)):]
		for len(rest) >= 9 {
			size := 9 + (int(rest[0])<<16 | int(rest[1])<<8 | int(rest[2]))
			if rest[3] == 4 {
				for one := rest[9:min(len(rest), size)]; len(one) >= 6; one = one[6:] {
					if one[1] == 5 {
						s.frameLimit = int(binary.BigEndian.Uint32(one[2:]))
					}
				}
			}
			if rest[3] == 1 {
				stream = binary.BigEndian.Uint32(rest[5:]) & 0x7fffffff
				return true
			}
			rest = rest[min(len(rest), size):]
		}
		return false
	})
	return stream
}

func (s *session) head(fields ...string) []byte {
	block := []byte{0x88}
	for i := 0; i < len(fields); i += 2 {
		block = append(block, literal(fields[i], fields[i+1])...)
	}
	return frame(1, 4, s.stream(), block)
}

func (s *session) last(body string) []byte {
	var out []byte
	for len(body) > 16384 {
		out = append(out, frame(0, 0, s.stream(), []byte(body[:16384]))...)
		body = body[16384:]
	}
	return append(out, frame(0, 1, s.stream(), []byte(body))...)
}

func (s *session) frames(list ...[]byte) error {
	s.stream()
	out := append(frame(4, 0, 0, nil), frame(4, 1, 0, nil)...)
	for _, one := range list {
		out = append(out, one...)
	}
	if err := s.write(out); err != nil {
		return err
	}
	return s.goodbye()
}

func with(make func(*session) []byte) func(*session) error {
	return func(s *session) error { return s.frames(make(s), s.last(s.play.body)) }
}

func early(one []byte) func(*session) error {
	return func(s *session) error { return s.frames(one, s.head(), s.last(s.play.body)) }
}

func field(name, value string) func(*session) error {
	return with(func(s *session) []byte { return s.head(name, value) })
}

func pour(prepare func(*session) []byte, one func(*session) []byte) func(*session) error {
	return func(s *session) error {
		s.stream()
		if err := s.write(append(frame(4, 0, 0, nil), prepare(s)...)); err != nil {
			return err
		}
		batch := bytes.Repeat(one(s), max(1, 200000/len(one(s))))
		for {
			if err := s.write(batch); err != nil {
				return err
			}
		}
	}
}

func nothing(*session) []byte { return nil }

const bomb = 1 << 30

func gzipBomb() []byte {
	const part = 1 << 24
	var out bytes.Buffer
	writer, _ := gzip.NewWriterLevel(&out, 9)
	zeros := make([]byte, part)
	writer.Write(zeros)
	writer.Flush()
	first := out.Len()
	writer.Write(zeros)
	writer.Flush()
	again := bytes.Clone(out.Bytes()[first:])
	packed := bytes.Clone(out.Bytes()[:first])
	sum := crc32.NewIEEE()
	sum.Write(zeros)
	for size := part; size < bomb; size += part {
		packed = append(packed, again...)
		sum.Write(zeros)
	}
	packed = append(packed, 1, 0, 0, 0xff, 0xff)
	packed = binary.LittleEndian.AppendUint32(packed, sum.Sum32())
	return binary.LittleEndian.AppendUint32(packed, bomb&0xffffffff)
}

func zstdBomb() []byte {
	out := []byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0x58}
	const part = 1 << 17
	for size := 0; size < bomb; size += part {
		header := uint32(part)<<3 | 1<<1
		if size+part == bomb {
			header |= 1
		}
		out = append(out, byte(header), byte(header>>8), byte(header>>16), 0)
	}
	return out
}

func brotliBomb() []byte {
	var out []byte
	held, count := uint64(0), uint(0)
	put := func(value uint64, width uint) {
		held |= value << count
		for count += width; count >= 8; count -= 8 {
			out = append(out, byte(held))
			held >>= 8
		}
	}
	put(0, 1)
	const part = 1 << 24
	for size := 0; size < bomb; size += part {
		put(0, 1)
		put(2, 2)
		put(part-1, 24)
		put(0, 1)
		put(0, 3)
		put(0, 6)
		put(0, 2)
		put(0, 2)
		put(1, 4)
		put(0, 8)
		put(1, 4)
		put(399, 10)
		put(1, 4)
		put(16, 6)
		put(part-1-2118, 24)
		put(0, 1)
	}
	put(3, 2)
	put(0, 7)
	return out
}

func twice(pack func() []byte) func() []byte {
	return func() []byte {
		var out bytes.Buffer
		writer, _ := gzip.NewWriterLevel(&out, 9)
		writer.Write(pack())
		writer.Close()
		return out.Bytes()
	}
}

func explode(coding string, pack func() []byte) *play {
	var packed []byte
	var once sync.Once
	return &play{
		name: "1 GB in a small " + coding + " body", rfc: "9110 17.6", wish: bounded, isHTTP: true, coding: coding, bytes: bomb,
		reply: func(s *session) error {
			if !bytes.Contains(bytes.ToLower(s.request), []byte(strings.Split(coding, ",")[0])) {
				s.isSkipped = true
				return honest(s)
			}
			once.Do(func() { packed = pack() })
			return s.answer(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: %s\r\nContent-Length: %d\r\n\r\n%s", coding, len(packed), packed))
		},
	}
}

func headerBomb(s *session) error {
	first := append([]byte{0x40}, literal("a", strings.Repeat("a", 4000))[1:]...)
	block := append([]byte{0x88}, first...)
	block = append(block, bytes.Repeat([]byte{0xbe}, 12000)...)
	list := [][]byte{frame(1, 0, s.stream(), block)}
	for range 3 {
		list = append(list, frame(9, 0, s.stream(), bytes.Repeat([]byte{0xbe}, 16384)))
	}
	list = append(list, frame(9, 4, s.stream(), nil), s.last(s.play.body))
	return s.frames(list...)
}

func ticket(count byte) []byte {
	return message(4, append([]byte{0, 0, 1, 0, 1, 2, 3, 4, 1, count, 0, 4}, 'a', 'b', 'c', 'd', 0, 0))
}

func plays() []*play {
	unknown := extension(0x5555, nil)
	big := strings.Repeat("0123456789abcdef", 1<<21)
	small := big[:1<<20]
	twoLengths := "HTTP/1.1 200 OK\r\nContent-Length: 40\r\nContent-Length: 5\r\n\r\nhello"
	closing := "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + hello
	h1 := func(name, rfc string, wish wish, reply func(*session) error) *play {
		return &play{name: name, rfc: rfc, wish: wish, isHTTP: true, reply: reply}
	}
	h2 := func(name, rfc string, wish wish, reply func(*session) error) *play {
		return &play{name: name, rfc: rfc, wish: wish, isHTTP: true, isHTTP2: true, reply: reply}
	}
	list := []*play{
		{name: "honest page", rfc: "8446", wish: page},
		{name: "handshake in 1-byte records", rfc: "8446 5.1", wish: page, pieces: 1},
		{name: "handshake in one record", rfc: "8446 5.1", wish: page, pieces: -1},
		{name: "wrong Finished", rfc: "8446 4.4.4", wish: refuse, flips: "F"},
		{name: "wrong CertificateVerify", rfc: "8446 4.4.3", wish: refuse, flips: "V"},
		{name: "no CertificateVerify", rfc: "8446 4.4.3", wish: refuse, order: "ECF"},
		{name: "no Certificate", rfc: "8446 4.4.2", wish: refuse, order: "EVF"},
		{name: "Finished straight away", rfc: "8446 4.4", wish: refuse, order: "EF"},
		{name: "Certificate before EncryptedExtensions", rfc: "8446 4.3.1", wish: refuse, order: "CEVF"},
		{name: "EncryptedExtensions twice", rfc: "8446 4.3.1", wish: refuse, order: "EECVF"},
		{name: "Certificate twice", rfc: "8446 4.4", wish: refuse, order: "ECCVF"},
		{name: "Finished twice", rfc: "8446 4.4.4", wish: refuse, order: "ECVFF"},
		{name: "page data before Finished", rfc: "8446 4.4.4", wish: refuse, order: "ECV-F", between: func(s *session) error { return s.record(data, []byte("x")) }},
		{name: "TLS 1.2 with the downgrade mark", rfc: "8446 4.1.3", wish: refuse, start: func(s *session) error { return s.downgrade("DOWNGRD\x01", 16) }},
		{name: "TLS 1.2 with the TLS 1.1 mark", rfc: "8446 4.1.3", wish: refuse, start: func(s *session) error { return s.downgrade("DOWNGRD\x00", 16) }},
		{name: "TLS 1.2 with a session id of 33 bytes", rfc: "5246 7.4.1.3", wish: refuse, start: func(s *session) error { return s.downgrade("12345678", 33) }},
		{name: "extension we did not ask for", rfc: "8446 4.2", wish: refuse, extensions: unknown},
		{name: "key_share in EncryptedExtensions", rfc: "8446 4.2", wish: refuse, extensions: extension(51, []byte{0, 29})},
		{name: "repeated extension", rfc: "8446 4.2", wish: refuse, extensions: append(extension(10, []byte{0, 2, 0, 29}), extension(10, []byte{0, 2, 0, 29})...)},
		{name: "unasked extension in ServerHello", rfc: "8446 4.2", wish: refuse, greeting: unknown},
		{name: "repeated extension in ServerHello", rfc: "8446 4.2", wish: refuse, greeting: extension(43, []byte{3, 4})},
		{name: "empty handshake record", rfc: "8446 5.1", wish: refuse, order: "E-CVF", between: func(s *session) error { return s.record(handshake, nil) }},
		{name: "empty handshake record later", rfc: "8446 5.1", wish: refuse, reply: inject(handshake, nil)},
		{name: "page data inside a message", rfc: "8446 5.1", wish: refuse, reply: inject(handshake, ticket(1)[:6])},
		{name: "record of 16385 bytes", rfc: "8446 5.2", wish: refuse, reply: func(s *session) error {
			return s.long(16385)
		}},
		{name: "record of 17000 bytes", rfc: "8446 5.2", wish: refuse, reply: func(s *session) error {
			return s.long(17000)
		}},
		{name: "record without a type", rfc: "8446 5.4", wish: refuse, reply: func(s *session) error {
			if err := s.record(0, make([]byte, 20)); err != nil {
				return err
			}
			return honest(s)
		}},
		{name: "change_cipher_spec after the handshake", rfc: "8446 5", wish: refuse, reply: func(s *session) error {
			if err := s.raw([]byte{changeCipher, 3, 3, 0, 1, 1}); err != nil {
				return err
			}
			return honest(s)
		}},
		{name: "key update", rfc: "8446 4.6.3", wish: page, reply: update(0)},
		{name: "key update that asks for ours", rfc: "8446 4.6.3", wish: page, reply: update(1)},
		{name: "key update that must be answered", rfc: "8446 4.6.3", wish: page, isHTTP: true, isHTTP2: true, reply: func(s *session) error {
			head := s.head()
			if err := s.write(append(append(frame(4, 0, 0, nil), frame(4, 1, 0, nil)...), head...)); err != nil {
				return err
			}
			if err := s.record(handshake, message(24, []byte{1})); err != nil {
				return err
			}
			s.out = s.out.next()
			token := []byte("answered")
			if err := s.write(frame(6, 0, 0, token)); err != nil {
				return err
			}
			if !s.await(func() bool { return bytes.Contains(s.request, token) }) || !s.saw(124)() {
				return nil
			}
			if err := s.write(s.last(s.play.body)); err != nil {
				return err
			}
			return s.goodbye()
		}},
		{name: "malformed key update", rfc: "8446 4.6.3", wish: refuse, reply: update(2)},
		{name: "20,000 tickets, then the page", rfc: "8446 4.6.1", wish: bounded, reply: func(s *session) error {
			for i := range 20000 {
				if err := s.record(handshake, ticket(byte(i))); err != nil {
					return err
				}
			}
			return honest(s)
		}},
		{name: "endless tickets", rfc: "8446 4.6.1", wish: bounded, reply: func(s *session) error { return s.flood(handshake, ticket(1)) }},
		{name: "endless key updates", rfc: "8446 4.6.3", wish: bounded, reply: func(s *session) error {
			for {
				if err := s.record(handshake, message(24, []byte{0})); err != nil {
					return err
				}
				s.out = s.out.next()
			}
		}},
		{name: "endless empty data records", rfc: "8446 5.4", wish: bounded, reply: endless(data, nil)},
		{name: "endless change_cipher_spec", rfc: "8446 5", wish: bounded, order: "E-CVF", between: func(s *session) error {
			batch := bytes.Repeat([]byte{changeCipher, 3, 3, 0, 1, 1}, 1000)
			for {
				if err := s.raw(batch); err != nil {
					return err
				}
			}
		}},
		{name: "handshake cut at 40 points", rfc: "8446 6.1", wish: refuse, turns: 40, start: func(s *session) error {
			s.left = s.turn * 1000 / 40
			return errors.Join(s.greet(), errCut)
		}},
		{name: "endless handshake message", rfc: "8446 4", wish: bounded, order: "E-CVF", between: func(s *session) error {
			if err := s.record(handshake, []byte{11, 255, 255, 255}); err != nil {
				return err
			}
			return s.flood(handshake, make([]byte, 16000))
		}},
		{name: "retry for a share we sent", rfc: "8446 4.1.4", wish: refuse, start: func(s *session) error { return s.again(1, true) }},
		{name: "two retries", rfc: "8446 4.1.4", wish: refuse, start: func(s *session) error { return s.again(2, false) }},
		{name: "sized page cut at 60 points", rfc: "9112 8", wish: refuse, turns: 60, reply: cut(sized(hello))},
		{name: "sized page cut politely at 60 points", rfc: "9112 8", wish: refuse, turns: 60, reply: politeCut(sized(hello))},

		h1("chunked page cut at 60 points", "9112 8", refuse, cut(strings.TrimSuffix(chunks(hello, 7), "0\r\n\r\n"))),
		h1("unsized page without close_notify", "9112 8", refuse, func(s *session) error { return s.write([]byte(closing)) }),
		h1("unsized page with close_notify", "9112 6.3", page, text(closing)),
		h1("two different Content-Lengths", "9112 6.3", refuse, text(twoLengths)),
		h1("Transfer-Encoding: gzip, chunked", "9112 6.1", refuse, text("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")),
		h1("chunk size that overflows", "9112 7.1", refuse, text("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000005\r\nhello\r\n0\r\n\r\n")),
		h1("endless headers", "9110 5.4", bounded, func(s *session) error {
			s.write([]byte("HTTP/1.1 200 OK\r\n"))
			for i := 0; ; i++ {
				if err := s.write([]byte(fmt.Sprintf("x-%d: %s\r\n", i, small[:8000]))); err != nil {
					return err
				}
			}
		}),
		h1("endless 1xx answers", "9110 15.2", bounded, func(s *session) error {
			batch := bytes.Repeat([]byte("HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"), 300)
			for {
				if err := s.write(batch); err != nil {
					return err
				}
			}
		}),
		h1("one byte a second", "none", bounded, drip),
		{name: "32 MB in 16 KB chunks", rfc: "9112 7.1", wish: page, isHTTP: true, body: big, reply: func(s *session) error { return s.answer(chunks(big, 16384)) }},
		{name: "32 MB in 1 KB chunks", rfc: "9112 7.1", wish: page, isHTTP: true, body: big, reply: func(s *session) error { return s.answer(chunks(big, 1024)) }},
		{name: "1 MB in 1-byte chunks", rfc: "9112 7.1", wish: page, isHTTP: true, body: small, reply: func(s *session) error { return s.answer(chunks(small, 1)) }},
		{name: "8 KB of headers in 1-byte records", rfc: "8446 5.1", wish: page, isHTTP: true, reply: func(s *session) error {
			head := "HTTP/1.1 200 OK\r\nx-a: " + small[:8192] + "\r\n" + sized(hello)[17:]
			for i := range len(head) {
				if err := s.record(data, []byte{head[i]}); err != nil {
					return err
				}
			}
			return s.goodbye()
		}},
		explode("gzip", gzipBomb),
		explode("gzip, gzip", twice(gzipBomb)),
		explode("br", brotliBomb),
		explode("zstd", zstdBomb),

		h2("honest page over HTTP/2", "9113", page, honest),
		h2("HTTP/2 page cut at 60 points", "9113 5.4", refuse, func(s *session) error {
			all := append(frame(4, 0, 0, nil), s.head()...)
			all = append(all, s.last(hello)...)
			return s.write(all[:s.turn*len(all)/60])
		}),
		h2("line break in a header value", "9113 8.2.1", refuse, field("x-a", "b\r\nset-cookie: c=d")),
		h2("uppercase header name", "9113 8.2.1", refuse, field("X-A", "b")),
		h2("unknown pseudo header", "9113 8.3", refuse, field(":x", "b")),
		h2("Content-Length that is too long", "9113 8.1.1", refuse, field("content-length", "100")),
		h2("window of 0 bytes for us", "9113 6.9.2", page, early(frame(4, 0, 0, []byte{0, 4, 0, 0, 0, 0}))),
		h2("window update of 0", "9113 6.9", refuse, early(frame(8, 0, 0, []byte{0, 0, 0, 0}))),
		h2("settings out of range", "9113 6.5.2", refuse, early(frame(4, 0, 0, []byte{0, 5, 0, 0, 0, 1}))),
		h2("frame longer than allowed", "9113 4.2", refuse, func(s *session) error {
			s.stream()
			return s.frames(s.head(), frame(0, 1, s.stream(), make([]byte, s.frameLimit+1)))
		}),
		h2("data before headers", "9113 8.1", refuse, func(s *session) error { return s.frames(s.last(hello), s.head()) }),
		h2("headers interrupted by a ping", "9113 6.10", refuse, func(s *session) error {
			return s.frames(frame(1, 0, s.stream(), []byte{0x88}), frame(6, 0, 0, make([]byte, 8)), frame(9, 4, s.stream(), nil), s.last(hello))
		}),
		h2("pushed page", "9113 8.4", refuse, with(func(s *session) []byte {
			return append(frame(5, 4, s.stream(), []byte{0, 0, 0, 2, 0x82, 0x84, 0x87}), s.head()...)
		})),
		h2("200 MB of headers in 60 KB", "9113 10.5.1", bounded, headerBomb),
		h2("endless settings", "9113 10.5", bounded, pour(nothing, func(*session) []byte { return frame(4, 0, 0, []byte{0, 3, 0, 0, 0, 100}) })),
		h2("endless pings", "9113 10.5", bounded, pour(nothing, func(*session) []byte { return frame(6, 0, 0, make([]byte, 8)) })),
		h2("endless resets", "9113 10.5", bounded, pour(nothing, func(s *session) []byte { return frame(3, 0, s.stream()+2, make([]byte, 4)) })),
		h2("endless continuations", "9113 10.5.1", bounded, pour(
			func(s *session) []byte { return frame(1, 0, s.stream(), []byte{0x88}) },
			func(s *session) []byte { return frame(9, 0, s.stream(), literal("a", small[:4000])) })),
		h2("endless empty continuations", "9113 10.5.1", bounded, pour(
			func(s *session) []byte {
				return append(frame(1, 0, s.stream(), append([]byte{0x88}, literal("a", small[:16000])...)), bytes.Repeat(frame(9, 0, s.stream(), literal("a", small[:16000])), 10)...)
			},
			func(s *session) []byte { return frame(9, 0, s.stream(), nil) })),
		h2("endless empty data frames", "9113 10.5", bounded, pour((*session).open, func(s *session) []byte { return frame(0, 0, s.stream(), nil) })),
		{name: "1 MB in 1-byte data frames", rfc: "9113 10.5", wish: bounded, isHTTP: true, isHTTP2: true, body: small, reply: func(s *session) error {
			list, stream := s.head(), s.stream()
			for i := range len(small) {
				list = append(list, frame(0, 0, stream, []byte{small[i]})...)
			}
			return s.frames(list, frame(0, 1, stream, nil))
		}},
	}
	for _, one := range list {
		if one.body == "" {
			one.body = hello
		}
		if one.name == "chunked page cut at 60 points" || one.name == "HTTP/2 page cut at 60 points" {
			one.turns = 60
		}
		if one.turns == 0 {
			one.turns = 1
		}
		if one.reply == nil {
			one.reply = honest
		}
	}
	return list
}

func (s *session) open() []byte { return s.head() }
