// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type mock string

func (m mock) RoundTrip(r *http.Request) (*http.Response, error) {
	b, e := os.ReadFile(filepath.Join(string(m), filepath.Base(r.URL.Path)))
	if e != nil {
		return nil, e
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b))}, nil
}
func TestLifecycle(t *testing.T) {
	t.Setenv("RPKG_LAN_IP", "127.0.0.1")
	data = t.TempDir()
	run = t.TempDir()
	upstream = "127.0.0.1:1054"
	if addr := os.Getenv("HS_DNS"); addr != "" {
		resolver(t, addr)
	}
	defer func() {
		if engine != nil {
			engine.Close()
			engine = nil
		}
	}()
	if bootstrap() != nil {
		t.Fatal("setup")
	}
	call := func(q obj) string {
		q["CSRF"] = csrf
		b, _ := json.Marshal(q)
		w := httptest.NewRecorder()
		ui(w, httptest.NewRequest("POST", "/", bytes.NewReader(b)))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	ok := func(q obj) {
		if res := call(q); res != "{}" {
			t.Fatal(res)
		}
	}
	w := httptest.NewRecorder()
	ui(w, httptest.NewRequest("POST", "/", strings.NewReader("{}")))
	if w.Code != 403 {
		t.Fatal("csrf")
	}
	const raw = "proxies:\n  - {name: example, type: trojan, server: example.org, port: 443, password: fake-test-only}\n"
	ok(obj{"Action": "import", "Mode": "local", "Raw": raw, "Minutes": 30})
	if strings.Contains(call(obj{"Action": "status"}), "fake-test-only") {
		t.Fatal("leak")
	}
	ok(obj{"Action": "edit", "Groups": []Pool{{Name: "fast", Auto: true, Nodes: []string{"example"}}}, "Rules": []Policy{{"example.com", "fast"}, {"example.net", "DIRECT"}}})
	ok(obj{"Action": "rollback"})
	old := last
	if !strings.Contains(call(obj{"Action": "import", "Mode": "local", "Raw": "garbage", "Minutes": 15}), "error") || last != old || engine == nil {
		t.Fatal("rollback")
	}
	if dir := os.Getenv("HS_FIXTURE"); dir != "" {
		var s Source
		if load(filepath.Join(dir, "source.json"), &s) != nil {
			t.Fatal("source")
		}
		client.Transport = mock(dir)
		ok(obj{"Action": "import", "Mode": "gist", "Source": s, "Minutes": 30})
		ok(obj{"Action": "sync"})
		body := call(obj{"Action": "status"})
		if strings.Contains(body, s.Root) || strings.Contains(body, s.Key) {
			t.Fatal("leak")
		}
		var out struct{ Nodes, Groups []obj }
		json.Unmarshal([]byte(body), &out)
		t.Log("nodes", len(out.Nodes), "groups", len(out.Groups))
		if len(out.Nodes) == 0 {
			t.Fatal("empty")
		}
		s.Key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		if !strings.Contains(call(obj{"Action": "import", "Mode": "gist", "Source": s, "Minutes": 30}), "error") {
			t.Fatal("bad signature")
		}
		p, _, e := slot(last)
		if e != nil {
			t.Fatal(e)
		}
		engine.Close()
		engine = nil
		if start(last, p) != nil {
			t.Fatal("restart")
		}
		engine.Close()
		engine = nil
		if os.Remove(filepath.Join(last, "settings.json")) != nil {
			t.Fatal("migration")
		}
		os.WriteFile(filepath.Join(data, "current"), []byte(filepath.Base(last)), 0600)
		last = ""
		prefs = Settings{}
		active = 0
		if bootstrap() != nil {
			t.Fatal("setup restart")
		}
		client.Transport = mock(t.TempDir())
		ok(obj{"Action": "import", "Mode": "gist", "Source": p.Source, "Minutes": 30})
		if last == "" || len(results) > 0 {
			t.Fatal("migration")
		}
		if os.Getenv("HS_LIVE") == "1" {
			testRedirect(t)
		}

	}
	summary, _ := json.Marshal(observe(time.Now()))
	if !bytes.Contains(summary, []byte("download_bytes")) || bytes.Contains(summary, []byte("example.org")) || bytes.Contains(summary, []byte("fake-test-only")) {
		t.Fatal("summary")
	}
	t.Log(string(summary))
	testFilterWire(t)
	c, e := net.Dial("udp", "127.0.0.1:1168")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte("\x00\x09\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x06google\x03com\x00\x00\x01\x00\x01"))
	b := make([]byte, 512)
	n, e := c.Read(b)
	if e != nil || n < 4 || b[n-4] != 198 || b[n-3] != 19 {
		t.Fatal("DNS", n, e)
	}
}
func TestImport(t *testing.T) {
	if _, e := localProfile([]byte("trojan://sample@127.0.0.1:443")); e == nil {
		t.Fatal("loopback node")
	}
	if _, e := localProfile([]byte("trojan://fake@example.org:443#test")); e != nil {
		t.Fatal(e)
	}
	if _, e := localProfile([]byte("trojan://fake@example.org:443?allowInsecure=1#test")); e == nil {
		t.Fatal("insecure")
	}
	if _, _, e := subscription("https://127.0.0.1:443"); e == nil {
		t.Fatal("loopback")
	}
}
