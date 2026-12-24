package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

func fail(address string, why error) {
	fmt.Printf("%s,,,,,,,000\n", address)
	fmt.Fprintf(os.Stderr, "%s: %v\n", address, why)
	os.Exit(1)
}

func fetch(address string, target *url.URL, config *tls.Config) (string, []byte, error) {
	var steps [6]time.Time
	steps[0] = time.Now()
	addresses, err := net.LookupHost(target.Hostname())
	if err != nil {
		return "", nil, err
	}
	steps[1] = time.Now()
	var connection net.Conn
	for _, one := range addresses {
		if connection, err = net.Dial("tcp", net.JoinHostPort(one, target.Port())); err == nil {
			break
		}
	}
	if err != nil {
		return "", nil, err
	}
	defer connection.Close()
	steps[2] = time.Now()
	secure := tls.Client(connection, config)
	if err := secure.Handshake(); err != nil {
		return "", nil, err
	}
	steps[3] = time.Now()
	if _, err := fmt.Fprintf(secure, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target.RequestURI(), target.Host); err != nil {
		return "", nil, err
	}
	reader := bufio.NewReader(secure)
	if _, err := reader.Peek(1); err != nil {
		return "", nil, err
	}
	steps[4] = time.Now()
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		return "", nil, err
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", nil, err
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		return "", nil, fmt.Errorf("bytes after the end: %v", err)
	}
	steps[5] = time.Now()
	ms := func(from, to int) float64 { return float64(steps[to].Sub(steps[from]).Nanoseconds()) / 1e6 }
	return fmt.Sprintf("%s,%.3f,%.3f,%.3f,0,%.3f,%.3f,%d", address, ms(0, 1), ms(1, 2), ms(2, 3), ms(3, 4), ms(0, 5), response.StatusCode), body, nil
}

func serve(target *url.URL, config *tls.Config) error {
	addresses, err := net.LookupHost(target.Hostname())
	if err != nil {
		return err
	}
	asked := bufio.NewReader(os.Stdin)
	for {
		if _, err := asked.ReadBytes('\n'); err != nil {
			return nil
		}
		connection, err := net.Dial("tcp", net.JoinHostPort(addresses[0], target.Port()))
		if err != nil {
			return err
		}
		start := time.Now()
		if err := tls.Client(connection, config).Handshake(); err != nil {
			return err
		}
		taken := time.Since(start)
		connection.Close()
		fmt.Println(taken.Nanoseconds())
	}
}

func main() {
	x25519 := flag.Bool("x25519", false, "")
	resume := flag.Bool("resume", false, "")
	serves := flag.Bool("serve", false, "")
	times := flag.Int("times", 1, "")
	threads := flag.Int("threads", 0, "")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: client [--x25519] [--resume] [--serve] [--times N] [--threads N] URL [FILE]")
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	address := flag.Arg(0)
	target, err := url.Parse(address)
	if err != nil {
		fail(address, err)
	}
	if target.Port() == "" {
		target.Host += ":443"
	}
	trust := os.Getenv("SSL_CERT_FILE")
	if trust == "" {
		trust = "/etc/ssl/cert.pem"
	}
	text, err := os.ReadFile(trust)
	if err != nil {
		fail(address, err)
	}
	config := &tls.Config{RootCAs: x509.NewCertPool(), ServerName: strings.TrimSuffix(target.Hostname(), ".")}
	config.RootCAs.AppendCertsFromPEM(text)
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	if *x25519 {
		config.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	if *resume {
		config.ClientSessionCache = tls.NewLRUClientSessionCache(8)
	}
	if *serves {
		if err := serve(target, config); err != nil {
			fail(address, err)
		}
		return
	}
	if *threads > 0 {
		var group sync.WaitGroup
		for range *threads {
			group.Go(func() {
				for range *times {
					if _, _, err := fetch(address, target, config); err != nil {
						fail(address, err)
					}
				}
			})
		}
		group.Wait()
		return
	}
	for range *times {
		line, body, err := fetch(address, target, config)
		if err != nil {
			fail(address, err)
		}
		fmt.Println(line)
		if flag.NArg() > 1 {
			if err := os.WriteFile(flag.Arg(1), body, 0o644); err != nil {
				fail(address, err)
			}
		}
	}
	if os.Getenv("ALLOCATIONS") != "" {
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		fmt.Fprintf(os.Stderr, "allocations %d %d\n", stats.Mallocs, stats.TotalAlloc)
	}
}
