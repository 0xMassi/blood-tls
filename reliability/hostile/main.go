package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	patience   = 8 * time.Second
	muchMemory = 256 << 20
	allMemory  = 2 << 30
	desks      = 5
)

type client struct {
	name    string
	args    []string
	onlyTLS bool
}

type outcome struct {
	verdict string
	detail  string
	memory  int64
	seconds float64
	turn    int
}

var ranks = []string{"", "n/a", "ok", "refuses", "ACCEPTS", "WRONG PAGE", "MEMORY", "HANGS", "CRASHES"}

var trouble = regexp.MustCompile(`panic|panicked|blood trap|blood failure|Assertion|goroutine \d|AddressSanitizer|fatal error`)

type desk struct {
	site  *site
	port  int
	dir   string
	lock  sync.Mutex
	play  *play
	turn  int
	conns []*session
}

func (d *desk) open(first int) error {
	four, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(first)))
	if err != nil {
		return err
	}
	six, err := net.Listen("tcp", net.JoinHostPort("::1", strconv.Itoa(first)))
	if err != nil {
		four.Close()
		return err
	}
	d.port = first
	for _, listener := range []net.Listener{four, six} {
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				d.lock.Lock()
				s := &session{site: d.site, play: d.play, turn: d.turn, conn: conn, left: -1, frameLimit: 16384}
				s.arrived = sync.NewCond(&s.lock)
				d.conns = append(d.conns, s)
				d.lock.Unlock()
				go s.serve()
			}
		}()
	}
	return nil
}

func (s *session) serve() {
	start := (*session).greet
	if s.play.start != nil {
		start = s.play.start
	}
	err := start(s)
	if s.in != nil {
		go s.listen()
		if err == nil && s.await(func() bool { return len(s.request) > 0 }) {
			s.play.reply(s)
		}
	}
	s.conn.(*net.TCPConn).CloseWrite()
	if s.in == nil {
		io.Copy(io.Discard, s.conn)
	} else {
		s.await(func() bool { return false })
	}
	s.conn.Close()
}

func (d *desk) try(c client, p *play, turn int) outcome {
	d.lock.Lock()
	d.play, d.turn, d.conns = p, turn, nil
	d.lock.Unlock()
	file := filepath.Join(d.dir, "body")
	os.Remove(file)
	target := file
	if p.bytes == bomb {
		target = os.DevNull
	}
	args := append([]string{"measure"}, append(slices.Clone(c.args), fmt.Sprintf("https://localhost:%d/", d.port), target)...)
	self, _ := os.Executable()
	command := exec.Command(self, args...)
	command.Env = append(os.Environ(), "SSL_CERT_FILE="+filepath.Join(d.dir, "root.pem"))
	var said bytes.Buffer
	command.Stderr = &said
	out, err := command.Output()
	var run measured
	if err == nil {
		err = json.Unmarshal(out, &run)
	}
	if err != nil {
		return outcome{verdict: "CRASHES", detail: "not measured: " + err.Error()}
	}
	result := outcome{memory: run.Memory, seconds: run.Seconds, turn: turn, detail: strings.TrimSpace(said.String())}
	d.lock.Lock()
	isSkipped, hasFollowed := false, false
	for _, s := range d.conns {
		s.conn.Close()
		s.lock.Lock()
		isSkipped = isSkipped || s.isSkipped
		hasFollowed = hasFollowed || s.hasFollowed || s.saw(116)()
		s.lock.Unlock()
	}
	d.lock.Unlock()
	body, _ := os.ReadFile(file)
	isPage := string(body) == p.body
	switch {
	case isSkipped:
		result.verdict = "n/a"
	case run.IsBig:
		result.verdict = "MEMORY"
	case run.IsLate:
		result.verdict = "HANGS"
	case trouble.MatchString(result.detail) || run.Code == -1 || run.Code == 101:
		result.verdict = "CRASHES"
	case p.wish == bounded && result.memory > muchMemory:
		result.verdict = "MEMORY"
	case p.wish == bounded:
		result.verdict = "ok"
	case hasFollowed || p.wish == refuse && run.Code == 0:
		result.verdict = "ACCEPTS"
	case p.wish == refuse:
		result.verdict = "ok"
	case run.Code != 0:
		result.verdict = "refuses"
	case !isPage:
		result.verdict = "WRONG PAGE"
	default:
		result.verdict = "ok"
	}
	return result
}

type measured struct {
	Code    int
	Memory  int64
	Seconds float64
	IsBig   bool
	IsLate  bool
}

func measure(args []string) error {
	limit, stop := context.WithTimeout(context.Background(), patience)
	defer stop()
	command := exec.CommandContext(limit, args[0], args[1:]...)
	command.Stderr = os.Stderr
	began := time.Now()
	if err := command.Start(); err != nil {
		return err
	}
	var run measured
	isDone := make(chan struct{})
	var watch sync.WaitGroup
	watch.Go(func() {
		for {
			select {
			case <-isDone:
				return
			case <-time.After(300 * time.Millisecond):
			}
			out, _ := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(command.Process.Pid)).Output()
			if size, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); size<<10 > allMemory {
				run.IsBig = true
				command.Process.Kill()
				return
			}
		}
	})
	command.Wait()
	close(isDone)
	watch.Wait()
	run.Code, run.Seconds, run.IsLate = command.ProcessState.ExitCode(), time.Since(began).Seconds(), limit.Err() != nil
	run.Memory = int64(command.ProcessState.SysUsage().(*syscall.Rusage).Maxrss)
	if runtime.GOOS == "linux" {
		run.Memory <<= 10
	}
	return json.NewEncoder(os.Stdout).Encode(run)
}

func get(url, file string) error {
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	if err != nil {
		return err
	}
	roots.AppendCertsFromPEM(pem)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	reply, err := (&http.Client{Transport: transport}).Get(url)
	if err != nil {
		return err
	}
	defer reply.Body.Close()
	out, err := os.Create(file)
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, reply.Body); err != nil {
		return err
	}
	return out.Close()
}

func main() {
	if len(os.Args) == 4 && os.Args[1] == "get" {
		if err := get(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "serve" {
		if err := pages(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 2 && os.Args[1] == "measure" {
		if err := measure(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	only := flag.String("only", "", "run the cases whose name matches this expression")
	isLoud := flag.Bool("v", false, "print what each client said")
	first := flag.Int("port", 12000, "first port to try")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: hostile [flags] NAME=PROGRAM ... NAME:tls=PROGRAM ... curl go\nPROGRAM takes a URL and a file, and trusts SSL_CERT_FILE")
		flag.PrintDefaults()
	}
	flag.Parse()
	self, _ := os.Executable()
	dir, err := os.MkdirTemp("", "hostile")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	site := newSite()

	var clients []client
	for _, arg := range flag.Args() {
		name, path, isPath := strings.Cut(arg, "=")
		name, onlyTLS := strings.CutSuffix(name, ":tls")
		switch {
		case isPath:
			clients = append(clients, client{name: name, args: []string{path}, onlyTLS: onlyTLS})
		case name == "curl":
			script := filepath.Join(dir, "curl.sh")
			os.WriteFile(script, []byte("#!/bin/sh\nexec curl -qsS --compressed --cacert \"$SSL_CERT_FILE\" -o \"$2\" \"$1\"\n"), 0o700)
			clients = append(clients, client{name: name, args: []string{script}})
		case name == "go":
			clients = append(clients, client{name: name, args: []string{self, "get"}})
		}
	}
	if len(clients) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	list := slices.DeleteFunc(plays(), func(p *play) bool { return !regexp.MustCompile(*only).MatchString(p.name) })
	type job struct{ client, play, turn int }
	jobs := make(chan job)
	table := make([][]outcome, len(list))
	for i := range table {
		table[i] = make([]outcome, len(clients))
	}
	var lock sync.Mutex
	var work sync.WaitGroup
	for i := range desks {
		d := &desk{site: site, dir: filepath.Join(dir, strconv.Itoa(i))}
		os.Mkdir(d.dir, 0o700)
		os.WriteFile(filepath.Join(d.dir, "root.pem"), site.root, 0o600)
		err := errors.New("no port")
		for port := *first + i; err != nil && port < *first+500; port += desks {
			err = d.open(port)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.RemoveAll(dir)
			os.Exit(1)
		}
		work.Go(func() {
			for j := range jobs {
				c, p := clients[j.client], list[j.play]
				found := outcome{verdict: "n/a"}
				if !c.onlyTLS || !p.isHTTP {
					found = d.try(c, p, j.turn)
				}
				lock.Lock()
				if *isLoud {
					fmt.Fprintf(os.Stderr, "%s | %s | %d | %s | %.2fs %d MB | %.200q\n", p.name, c.name, j.turn, found.verdict, found.seconds, found.memory>>20, found.detail)
				}
				worst := &table[j.play][j.client]
				if slices.Index(ranks, found.verdict) > slices.Index(ranks, worst.verdict) {
					*worst = found
				}
				lock.Unlock()
			}
		})
	}
	began := time.Now()
	for p := range list {
		for turn := range list[p].turns {
			for c := range clients {
				jobs <- job{c, p, turn}
			}
		}
	}
	close(jobs)
	work.Wait()

	wishes := []string{"the page", "an error", "", "an end in 8 s and 256 MB"}
	fmt.Print("| Case | RFC | Right answer |")
	for _, c := range clients {
		fmt.Printf(" %s |", c.name)
	}
	fmt.Print("\n|---|---|---|" + strings.Repeat("---|", len(clients)) + "\n")
	for i, p := range list {
		fmt.Printf("| %s | %s | %s |", p.name, p.rfc, wishes[p.wish])
		for c := range clients {
			one := table[i][c]
			text := one.verdict
			if p.wish == bounded && text != "n/a" {
				text = fmt.Sprintf("%s, %.1f s, %d MB", text, one.seconds, one.memory>>20)
			}
			fmt.Printf(" %s |", text)
		}
		fmt.Println()
	}
	fmt.Println()
	fmt.Print("| Total |")
	for _, c := range clients {
		fmt.Printf(" %s |", c.name)
	}
	fmt.Print("\n|---|" + strings.Repeat("---|", len(clients)) + "\n")
	isRight := true
	for _, verdict := range ranks[1:] {
		fmt.Printf("| %s |", verdict)
		for c := range clients {
			cases := 0
			for i := range list {
				if table[i][c].verdict == verdict {
					cases++
				}
			}
			fmt.Printf(" %d |", cases)
			if c == 0 && cases > 0 && verdict != "ok" && verdict != "n/a" {
				isRight = false
			}
		}
		fmt.Println()
	}
	fmt.Fprintf(os.Stderr, "%.0f seconds\n", time.Since(began).Seconds())
	os.RemoveAll(dir)
	if !isRight {
		os.Exit(1)
	}
}
