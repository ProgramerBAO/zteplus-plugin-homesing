// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type sink struct {
	adapter.Router
	got chan string
}

func (s sink) RouteConnectionEx(_ context.Context, c net.Conn, _ adapter.InboundContext, _ N.CloseHandlerFunc) {
	b, _ := io.ReadAll(c)
	c.Close()
	s.got <- string(b)
}
func TestInspect(t *testing.T) {
	prev := current.Load()
	defer current.Store(prev)
	f := &filterState{Config: FilterConfig{Independent: true, Inspect: true, Deny: []string{"ads.example"}, Allow: []string{"ok.ads.example"}}}
	current.Store(f)
	for _, tc := range []struct {
		host  string
		port  uint16
		block bool
	}{{"ads.example", 443, true}, {"cdn.ads.example", 80, true}, {"ok.ads.example", 80, false}, {"ads.example", 8080, false}} {
		c, s := net.Pipe()
		out := make(chan string, 1)
		m := adapter.InboundContext{Destination: M.ParseSocksaddr("198.19.0.2:443")}
		m.Destination.Port = tc.port
		go (inspectRouter{sink{got: out}}).RouteConnectionEx(context.Background(), s, m, func(error) { out <- "blocked" })
		req := "GET / HTTP/1.1\r\nHost: " + tc.host + "\r\n\r\nbody"
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if tc.port == 443 {
			_ = tls.Client(c, &tls.Config{ServerName: tc.host}).Handshake()
		} else {
			_, _ = io.WriteString(c, req)
		}
		c.Close()
		if tc.block {
			req = "blocked"
		}
		select {
		case got := <-out:
			if got != req {
				t.Fatalf("wrong decision for %s", tc.host)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timeout")
		}
	}
}
func TestLibrary(t *testing.T) {
	dir := os.Getenv("HS_FIXTURE")
	if dir == "" {
		t.Skip("optional signed fixture")
	}
	var src Source
	if load(filepath.Join(dir, "source.json"), &src) != nil {
		t.Fatal("fixture")
	}
	old := client.Transport
	defer func() {
		client.Transport = old
		if engine != nil {
			engine.Close()
			engine = nil
		}
	}()
	client.Transport = mock(dir)
	data = t.TempDir()
	run = t.TempDir()
	last = ""
	active = 0
	checked = 0
	prefs = Settings{}
	upstream = "127.0.0.1:1054"
	a := Settings{Mode: "gist", Source: src, Label: "A", Minutes: 30}
	b := a
	b.Source.Root = "https://gist.githubusercontent.com/example/abc/raw/"
	b.Label = "B"
	b.Minutes = 90
	do := func(p Settings, id, cmd string) {
		t.Helper()
		if e := update(p, []byte(id), cmd); e != nil {
			t.Fatal(cmd, e)
		}
	}
	do(a, "", "import")
	t.Run("mixed", func(t *testing.T) { exerciseMixed(t, a) })
	do(Settings{Rules: []Policy{{"demo.example", "custom"}}, Groups: []Pool{{Name: "custom", Nodes: []string{"gone"}}}}, "", "edit")
	orig := engine
	do(b, "", "addFeed")
	if engine != orig || len(prefs.Others) != 1 {
		t.Fatal("backup changed live engine")
	}
	do(Settings{Label: "B2", Minutes: 45}, b.feed().id(), "editFeed")
	if engine != orig || prefs.Minutes != 30 || dueFeed(time.Now().Unix()+2701) == "" {
		t.Fatal("scheduling")
	}
	if update(b, nil, "addFeed") == nil || update(Settings{Minutes: 1}, []byte(b.feed().id()), "editFeed") == nil {
		t.Fatal("validation")
	}
	do(Settings{}, b.feed().id(), "switchFeed")
	if prefs.Label != "B2" || prefs.Minutes != 45 || len(prefs.Rules) != 1 || len(prefs.Groups) != 1 {
		t.Fatal("lost overrides")
	}
	client.Transport = mock(t.TempDir())
	if update(Settings{}, []byte(a.feed().id()), "switchFeed") == nil || prefs.Label != "B2" {
		t.Fatal("failed switch")
	}
	client.Transport = mock(dir)
	do(Settings{}, a.feed().id(), "switchFeed")
	saved, _, err := slot(last)
	if err != nil || saved.Minutes != 30 || saved.Others[0].Minutes != 45 || saved.Groups[0].Name != "custom" {
		t.Fatal("persist")
	}
	v, _ := json.Marshal(library(saved))
	if strings.Contains(string(v), src.Root) || strings.Contains(string(v), src.Key) {
		t.Fatal("secret")
	}
	do(Settings{}, b.feed().id(), "removeFeed")
	if len(prefs.Others) != 0 {
		t.Fatal("delete")
	}
}

var _ http.RoundTripper = mock("")

func TestOverlaySwitch(t *testing.T) {
	p := Settings{Groups: []Pool{{Name: "custom", Nodes: []string{"alpha", "beta"}}}, Rules: []Policy{{"test.example", "custom"}}}
	for _, tc := range []struct {
		nodes string
		count int
	}{{"alpha beta", 2}, {"beta", 1}, {"other", 0}, {"alpha beta", 2}} {
		var out []any
		for _, tag := range strings.Fields(tc.nodes) {
			out = append(out, obj{"server": "example.org", "tag": tag})
		}
		dns := obj{"rules": []any{}}
		c := obj{"outbounds": out, "dns": dns, "route": obj{"rules": []any{obj{}, obj{}}}, "inbounds": []any{}}
		if customize(c, p) != nil {
			t.Fatal("overlay")
		}
		if tc.count == 0 {
			if dns["rules"].([]any)[0].(obj)["action"] != "reject" {
				t.Fatal("missing target leaked")
			}
		} else if len(c["outbounds"].([]any)[len(out)].(obj)["outbounds"].([]string)) != tc.count {
			t.Fatal("membership")
		}
		if len(p.Groups[0].Nodes) != 2 || p.Rules[0].Target != "custom" {
			t.Fatal("mutation")
		}
	}
}
