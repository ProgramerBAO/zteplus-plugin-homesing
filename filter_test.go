// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	md "github.com/miekg/dns"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFilter(t *testing.T) {
	f := &filterState{Config: FilterConfig{Independent: true, Hours: 24, Allow: []string{"good.ads.example"}, Deny: []string{"ads.example"}, Custom: "https://example.org/private"}}
	if e := f.refresh(func(_ string, k *[]uint64) error {
		return parseFeed(strings.NewReader("payload:\n  - '+.tracker.example'\n  - 'one.example'\n||ad.example^\n0.0.0.0 host.example\nDOMAIN-SUFFIX,foo.example\n"), k)
	}); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(t.TempDir(), "cache")
	if e := f.save(file); e != nil {
		t.Fatal(e)
	}
	x, e := readFilter(file)
	if e != nil {
		t.Fatal(e)
	}
	for d, want := range map[string]bool{"x.good.ads.example": false, "ADS.EXAMPLE.": true, "notads.example": false, "a.tracker.example": true, "one.example": true, "a.one.example": false, "x.ad.example": true, "host.example": true, "sub.host.example": false, "foo.example": true} {
		if _, hit := x.lookup(cleanName(d)); hit != want {
			t.Fatal(d)
		}
	}
	b, _ := os.ReadFile(file)
	b[5] ^= 1
	os.WriteFile(file, b, 0600)
	if _, e = readFilter(file); e == nil {
		t.Fatal("corrupt cache")
	}
	for _, v := range []string{"", "<html>error</html>", "bad..example", "ads.example\n<script>"} {
		var k []uint64
		if parseFeed(strings.NewReader(v), &k) == nil {
			t.Fatal("invalid feed accepted")
		}
	}
	current.Store(f)
	defer current.Store(nil)
	b, _ = json.Marshal(filterStatus(false))
	if strings.Contains(string(b), "private") {
		t.Fatal("URL leaked")
	}
	data = t.TempDir()
	if beginFilter(FilterConfig{Hours: 6, Independent: true, Custom: "https://127.0.0.1/list"}, false, false) != nil {
		t.Fatal("start")
	}
	filterLock.Lock()
	filterLock.Unlock()
	if current.Load() != f || !strings.Contains(filterStatus(false)["message"].(string), "失败") {
		t.Fatal("bad update")
	}
}
func TestFullFeeds(t *testing.T) {
	dir := os.Getenv("HS_LISTS")
	if dir == "" {
		t.Skip("optional offline lists")
	}
	f := &filterState{Config: FilterConfig{Independent: true, Anti: true, Black: true, Hours: 24}}
	e := f.refresh(func(u string, k *[]uint64) error {
		name := "AdAntiAD.yaml"
		if u == blackURL {
			name = "AdBlackDomain.yaml"
		}
		in, e := os.Open(filepath.Join(dir, name))
		if e != nil {
			return e
		}
		defer in.Close()
		return parseFeed(in, k)
	})
	if e != nil {
		t.Fatal(e)
	}
	t.Log(f.Counts, len(f.keys), cap(f.keys)*8)
}
func testFilterWire(t *testing.T) {
	defer current.Store(nil)
	for _, network := range []string{"udp", "tcp"} {
		for _, block := range []bool{true, false} {
			c := FilterConfig{Hours: 24, Independent: true, Deny: []string{"google.com"}}
			if !block {
				c.Allow = []string{"www.google.com"}
			}
			current.Store(&filterState{Config: c})
			q := new(md.Msg).SetQuestion("www.google.com.", md.TypeA)
			r, _, e := (&md.Client{Net: network, Timeout: 2 * time.Second}).Exchange(q, "127.0.0.1:1168")
			if e != nil || block && r.Rcode != md.RcodeNameError || !block && (len(r.Answer) == 0 || !strings.Contains(r.Answer[0].String(), "198.19.")) {
				t.Fatal(network, block, e)
			}
		}
	}
	if filterStatus(false)["blocked"].(uint64) < 2 {
		t.Fatal("missing hits")
	}
}
