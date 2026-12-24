package main

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

func listen(first int) (net.Listener, int, error) {
	for port := first; port < first+100; port++ {
		if listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
			return listener, port, nil
		}
	}
	return nil, 0, fmt.Errorf("no port from %d", first)
}

type sleepy struct {
	lock sync.Mutex
	idle map[net.Conn]int
	used map[net.Conn]bool
}

func (s *sleepy) watch(conn net.Conn, state http.ConnState) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if state != http.StateIdle {
		if _, waslisted := s.idle[conn]; waslisted && state == http.StateActive && rand.IntN(10) == 0 {
			conn.(*tls.Conn).NetConn().Close()
		}
		delete(s.idle, conn)
		if state == http.StateClosed {
			delete(s.used, conn)
		}
		return
	}
	isnew := !s.used[conn] && conn.(*tls.Conn).ConnectionState().NegotiatedProtocol == "h2"
	s.used[conn] = true
	if isnew {
		return
	}
	turn := rand.Int()
	s.idle[conn] = turn
	if turn%3 > 0 {
		return
	}
	time.AfterFunc(time.Duration(5+rand.IntN(60))*time.Millisecond, func() {
		s.lock.Lock()
		defer s.lock.Unlock()
		if now, isidle := s.idle[conn]; isidle && now == turn {
			delete(s.idle, conn)
			conn.(*tls.Conn).NetConn().Close()
		}
	})
}

type dying struct{ net.Listener }

type mortal struct{ net.Conn }

func (d dying) Accept() (net.Conn, error) {
	conn, err := d.Listener.Accept()
	return mortal{conn}, err
}

func (m mortal) Write(part []byte) (int, error) {
	if rand.IntN(25) > 0 {
		return m.Conn.Write(part)
	}
	count, _ := m.Conn.Write(part[:rand.IntN(len(part)+1)])
	if rand.IntN(2) == 0 {
		m.Conn.(*net.TCPConn).SetLinger(0)
	}
	m.Conn.Close()
	return count, net.ErrClosed
}

func echo(out http.ResponseWriter, ask *http.Request) {
	size, err := strconv.Atoi(filepath.Base(ask.URL.Path))
	if err != nil || size < 0 || size > 1<<20 {
		http.Error(out, "size", http.StatusBadRequest)
		return
	}
	sum := fnv.New32a()
	if _, err := io.Copy(sum, ask.Body); err != nil {
		return
	}
	line := fmt.Appendf(nil, "%s%s %s %d\n", ask.Host, ask.URL.Path, ask.Header.Get("X-Mine"), sum.Sum32())
	out.Header().Set("X-Yours", ask.Header.Get("X-Mine"))
	out.Write(bytes.Repeat(line, size/len(line)+1)[:size])
}

func pages(dir string) error {
	site := newSite()
	if err := os.WriteFile(filepath.Join(dir, "root.pem"), site.root, 0o600); err != nil {
		return err
	}
	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<14)
	var packed, huge bytes.Buffer
	writer := gzip.NewWriter(&packed)
	writer.Write(big)
	writer.Close()
	writer = gzip.NewWriter(&huge)
	writer.Write(make([]byte, 65<<20))
	writer.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/small", func(out http.ResponseWriter, _ *http.Request) { out.Write(big[:100]) })
	mux.HandleFunc("/big", func(out http.ResponseWriter, _ *http.Request) { out.Write(big) })
	mux.HandleFunc("/chunks", func(out http.ResponseWriter, _ *http.Request) {
		for i := range 64 {
			out.Write(big[i*4096 : i*4096+4096])
			out.(http.Flusher).Flush()
		}
	})
	mux.HandleFunc("/move", func(out http.ResponseWriter, ask *http.Request) {
		http.SetCookie(out, &http.Cookie{Name: "a", Value: "b"})
		http.Redirect(out, ask, "/small", http.StatusFound)
	})
	send := func(body []byte) http.HandlerFunc {
		return func(out http.ResponseWriter, _ *http.Request) {
			out.Header().Set("Content-Encoding", "gzip")
			out.Write(body)
		}
	}
	mux.HandleFunc("/echo/", echo)
	mux.HandleFunc("/packed", send(packed.Bytes()))
	mux.HandleFunc("/bomb", send(huge.Bytes()))
	mux.HandleFunc("/cut", func(out http.ResponseWriter, _ *http.Request) {
		out.Header().Set("Content-Length", "262144")
		out.Write(big[:100000])
		panic(http.ErrAbortHandler)
	})
	pair := tls.Certificate{Certificate: site.chain, PrivateKey: site.key}
	ports := make([]int, 0, 6)
	for i := range 6 {
		protocols := []string{"h2", "http/1.1"}[i%2:]
		listener, port, err := listen(10100 + 100*i)
		if err != nil {
			return err
		}
		ports = append(ports, port)
		server := &http.Server{Handler: mux, ErrorLog: log.New(io.Discard, "", 0), TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: protocols}}
		switch i / 2 {
		case 1:
			server.ConnState = (&sleepy{idle: map[net.Conn]int{}, used: map[net.Conn]bool{}}).watch
		case 2:
			listener = dying{listener}
		}
		if i%2 == 1 {
			server.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
		}
		go server.ServeTLS(listener, "", "")
	}
	bad := slices.DeleteFunc(plays(), func(p *play) bool { return p.wish != refuse || p.turns > 1 })
	listener, port, err := listen(10900)
	if err != nil {
		return err
	}
	fmt.Println(append(ports, port))
	go func() {
		io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}()
	var turn atomic.Uint64
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		s := &session{site: site, play: bad[turn.Add(1)%uint64(len(bad))], conn: conn, left: -1, frameLimit: 16384}
		s.arrived = sync.NewCond(&s.lock)
		go s.serve()
	}
}
