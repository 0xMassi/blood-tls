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

var browser = [][2]string{
	{"sec-ch-ua", `"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"`},
	{"sec-ch-ua-mobile", "?0"},
	{"sec-ch-ua-platform", `"macOS"`},
	{"upgrade-insecure-requests", "1"},
	{"user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"},
	{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
	{"sec-fetch-site", "none"},
	{"sec-fetch-mode", "navigate"},
	{"sec-fetch-user", "?1"},
	{"sec-fetch-dest", "document"},
	{"accept-encoding", "gzip, deflate, br, zstd"},
	{"accept-language", "en-US,en;q=0.9"},
	{"priority", "u=0, i"},
}

func fail(address string, why error) {
	fmt.Printf("%s,,,,,,,000\n", address)
	fmt.Fprintf(os.Stderr, "%s: %v\n", address, why)
	os.Exit(1)
}

func fetch(address string, target *url.URL, config *tls.Config, addresses []string, asked *bufio.Reader) (string, []byte, error) {
	var steps [6]time.Time
	var err error
	steps[0] = time.Now()
	if addresses == nil {
		if addresses, err = net.LookupHost(target.Hostname()); err != nil {
			return "", nil, err
		}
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
	if asked != nil {
		fmt.Println("ready")
		if _, err := asked.ReadBytes('\n'); err != nil {
			os.Exit(0)
		}
	}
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
	if asked != nil {
		return fmt.Sprintf("%d %d", steps[3].Sub(steps[2]).Nanoseconds(), steps[5].Sub(steps[4]).Nanoseconds()), nil, nil
	}
	ms := func(from, to int) float64 { return float64(steps[to].Sub(steps[from]).Nanoseconds()) / 1e6 }
	return fmt.Sprintf("%s,%.3f,%.3f,%.3f,0,%.3f,%.3f,%d", address, ms(0, 1), ms(1, 2), ms(2, 3), ms(3, 4), ms(0, 5), response.StatusCode), body, nil
}

func stay(target *url.URL, config *tls.Config, times int) error {
	addresses, err := net.LookupHost(target.Hostname())
	if err != nil {
		return err
	}
	connection, err := net.Dial("tcp", net.JoinHostPort(addresses[0], target.Port()))
	if err != nil {
		return err
	}
	defer connection.Close()
	secure := tls.Client(connection, config)
	defer secure.Close()
	reader, fields := bufio.NewReader(secure), os.Getenv("FIELDS")
	for range times {
		if _, err := fmt.Fprintf(secure, "GET %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target.RequestURI(), target.Host, fields); err != nil {
			return err
		}
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			return err
		}
		if _, err := io.ReadAll(response.Body); err != nil || response.StatusCode != 200 {
			return fmt.Errorf("status %d: %v", response.StatusCode, err)
		}
	}
	return nil
}

func multiplex(target *url.URL, config *tls.Config, times int) error {
	client := http.Client{Transport: &http.Transport{TLSClientConfig: config.Clone(), ForceAttemptHTTP2: true}}
	defer client.CloseIdleConnections()
	for range times {
		request, err := http.NewRequest("GET", target.String(), nil)
		if err != nil {
			return err
		}
		for _, field := range browser {
			request.Header.Set(field[0], field[1])
		}
		response, err := client.Do(request)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || response.ProtoMajor != 2 || len(body) != 1024 {
			return fmt.Errorf("%s %d, %d bytes: %v", response.Proto, response.StatusCode, len(body), err)
		}
	}
	return nil
}

func serve(target *url.URL, config *tls.Config, isStepped bool) error {
	addresses, err := net.LookupHost(target.Hostname())
	if err != nil {
		return err
	}
	asked := bufio.NewReader(os.Stdin)
	for {
		if _, err := asked.ReadBytes('\n'); err != nil {
			return nil
		}
		if isStepped {
			line, _, err := fetch("", target, config, addresses, asked)
			if err != nil {
				return err
			}
			fmt.Println(line)
			continue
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
	isStepped := flag.Bool("steps", false, "")
	stays := flag.Bool("keep", false, "")
	isH2 := flag.Bool("h2", false, "")
	times := flag.Int("times", 1, "")
	threads := flag.Int("threads", 0, "")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: client [--x25519] [--resume] [--serve | --steps] [--keep | --h2] [--times N] [--threads N] URL [FILE]")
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
	if *serves || *isStepped {
		if err := serve(target, config, *isStepped); err != nil {
			fail(address, err)
		}
		return
	}
	if *threads > 0 {
		var group sync.WaitGroup
		for range *threads {
			group.Go(func() {
				if *stays || *isH2 {
					work := stay
					if *isH2 {
						work = multiplex
					}
					if err := work(target, config, *times); err != nil {
						fail(address, err)
					}
					return
				}
				for range *times {
					if _, _, err := fetch(address, target, config, nil, nil); err != nil {
						fail(address, err)
					}
				}
			})
		}
		group.Wait()
		return
	}
	for range *times {
		line, body, err := fetch(address, target, config, nil, nil)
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
