package main

import (
	"bytes"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestConformanceOutput(t *testing.T) {
	v, e := run([]string{"conformance", "run"})
	if e != nil {
		t.Fatal(e)
	}
	b, e := jsonMarshal(v)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(b, []byte(`"Slug"`)) || !bytes.Contains(b, []byte(`"slug"`)) || !bytes.Contains(b, []byte(`"INCONCLUSIVE"`)) {
		t.Fatal(string(b))
	}
}

func TestManifestAndNegotiate(t *testing.T) {
	v, e := run([]string{"manifest", "validate", "../../examples/manifest.json"})
	if e != nil {
		t.Fatal(e, v)
	}
	got, e := run([]string{"negotiate", "../../examples/versions.json"})
	if e != nil {
		t.Fatal(e, got)
	}
	rep, e := run([]string{"evidence", "examine", "../../examples/history.json"})
	if e != nil {
		t.Fatal(e, rep)
	}
}

func TestUsage(t *testing.T) {
	if _, e := run(nil); e == nil || e.Error() != "USAGE" {
		t.Fatal(e)
	}
}

func TestDiscoverNamedFile(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "journal.json")
	v, e := run([]string{"discover", "--init", "../../examples/request.json", state, "../../examples/manifest.json"})
	if e != nil {
		t.Fatal(e, v)
	}
	if got := v.(response).Coverage; len(got) != 1 || got[0].Status != "searched" {
		t.Fatal(got)
	}
	again, e := run([]string{"discover", "../../examples/request.json", state})
	if e != nil {
		t.Fatal(e, again)
	}
	missing := filepath.Join(dir, "absent.json")
	partial, e := run([]string{"discover", "--init", "../../examples/request.json", state + ".2", missing})
	if e == nil || e.Error() != "UNRESOLVED" {
		t.Fatal(e, partial)
	}
	if got := partial.(response).Coverage; len(got) != 1 || got[0].Status != "unreachable" {
		t.Fatal(got)
	}
	if _, e = os.Stat(state); e != nil {
		t.Fatal(e)
	}
}

func TestFetchOnlyNamedPath(t *testing.T) {
	body := []byte(`{"issuer":"demo:ab","profiles":["WWAP-SERVICE/0.1"],"service_catalog":[]}`)
	h := handler(body)
	for _, path := range []string{"/wwap/manifest", "/.well-known/wwap.json"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != string(body) {
			t.Fatal(path, rec.Code, rec.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/wwap/v1/quotes", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), "NOT_FOUND") {
		t.Fatal(rec.Code, rec.Body.String())
	}
	if _, e := fetch("http://127.0.0.1:1/wwap/v1/quotes", budget); e == nil || e.Error() != "PATH" {
		t.Fatal(e)
	}
	if _, e := fetch("http://127.0.0.1:1/wwap/manifest?x=1", budget); e == nil || e.Error() != "ORIGIN" {
		t.Fatal(e)
	}
	if _, e := fetch("http://example.com/wwap/manifest", budget); e == nil || e.Error() != "ORIGIN" {
		t.Fatal(e)
	}
	t.Run("live", func(t *testing.T) {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Skip("listening refused: " + e.Error())
		}
		addr := l.Addr().String()
		l.Close()
		d, e := net.DialTimeout("tcp", addr, time.Second)
		if d != nil {
			d.Close()
		}
		if e != nil && (errors.Is(e, syscall.EPERM) || errors.Is(e, syscall.EACCES)) {
			t.Skip("connecting refused: " + e.Error())
		}
		srv := httptest.NewServer(h)
		defer srv.Close()
		got, e := fetch(srv.URL+"/wwap/manifest", budget)
		if e != nil || !bytes.Equal(got, body) {
			t.Fatal(e, string(got))
		}
		if _, e = fetch(srv.URL+"/wwap/v1/quotes", budget); e == nil || e.Error() != "PATH" {
			t.Fatal(e)
		}
	})
}

func jsonMarshal(v any) ([]byte, error) {
	return marshal(v)
}
