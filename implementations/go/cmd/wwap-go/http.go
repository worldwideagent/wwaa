package main

import (
	"fmt"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const manifestPath = "/wwap/manifest"
const alias = "/.well-known/wwap.json"
const budget = 4 << 20

var fetchTimeout = 5 * time.Second
var readSourceFile = file
var newHTTPTransport = func() *http.Transport {
	return &http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 16384}
}

func read(r io.Reader, n int) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, int64(n)+1))
	if e != nil {
		return nil, wire.Err("READ")
	}
	if len(b) > n {
		return nil, wire.Err("BYTE_LIMIT")
	}
	return b, nil
}
func file(name string, n int) ([]byte, error) {
	f, e := openRegular(name)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return read(f, n)
}
func fetchFile(name string, n int) ([]byte, error) {
	type result struct {
		b   []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		b, err := readSourceFile(name, n)
		ch <- result{b, err}
	}()
	timer := time.NewTimer(fetchTimeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.b, r.err
	case <-timer.C:
		return nil, wire.Err("READ")
	}
}
func fetch(source string, n int) ([]byte, error) {
	if !strings.Contains(source, "://") {
		return fetchFile(source, n)
	}
	u, e := url.Parse(source)
	if e != nil || u.RawQuery != "" || u.ForceQuery || u.User != nil || u.Fragment != "" || u.RawPath != "" || !wire.IDs(source) {
		return nil, wire.Err("ORIGIN")
	}
	ip := net.ParseIP(u.Hostname())
	if !wire.HTTPS(source) && !(u.Scheme == "http" && ip.IsLoopback()) {
		return nil, wire.Err("ORIGIN")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = manifestPath
	}
	if u.Path != manifestPath && u.Path != alias {
		return nil, wire.Err("PATH")
	}
	tr := newHTTPTransport()
	defer tr.CloseIdleConnections()
	client := http.Client{Timeout: fetchTimeout, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, e := client.Get(u.String())
	if e != nil {
		return nil, wire.Err("CONTACT")
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, wire.Err("HTTP_STATUS")
	}
	return read(r.Body, n)
}
func handler(b []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "GET" || r.URL.Path != manifestPath && r.URL.Path != alias {
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":"NOT_FOUND"}`)
			return
		}
		w.Write(b)
	})
}
func publish(b []byte, address string) error {
	host, _, e := net.SplitHostPort(address)
	if e != nil || host == "" {
		return wire.Err("ADDRESS_REQUIRED")
	}
	l, e := net.Listen("tcp", address)
	if e != nil {
		return wire.Err("LISTEN")
	}
	server := http.Server{Handler: handler(b), ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 16384}
	output(map[string]string{"listening": l.Addr().String(), "status": "HTTP_DEMO_ONLY"})
	if server.Serve(l) != nil {
		return wire.Err("SERVER")
	}
	return nil
}
