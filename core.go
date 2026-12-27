// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/hysteria2"

	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/vless"
	sj "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	svc "github.com/sagernet/sing/service"

	"io"
	"net"
	"net/http"
	"os"

	"path/filepath"

	"strconv"
	"strings"
	"sync"

	"time"
)

type Source struct{ Root, Key string }
type Meta struct {
	Time  int64
	Files map[string]string
	Base  string
}
type Signed struct{ Body, Sig []byte }

var csrf = rand.Text()

var data, run, upstream string
var mu sync.RWMutex
var engine *box.Box
var state = "等待配置"
var active int64
var last string
var client = &http.Client{Timeout: 35 * time.Second, CheckRedirect: func(q *http.Request, v []*http.Request) error { return http.ErrUseLastResponse }}

func request(url string) ([]byte, error) {
	if !strings.HasPrefix(url, "https://gist.githubusercontent.com/") {
		return nil, errors.New("source")
	}
	r, e := client.Get(url)
	if e != nil {
		return nil, errors.New("fetch")
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, errors.New("status")
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if e != nil || len(b) >= 2<<20 {
		return nil, errors.New("size")
	}
	return b, nil
}
func (src Source) verify(raw []byte) (m Meta, e error) {
	var s Signed
	k, _ := base64.StdEncoding.DecodeString(src.Key)
	if json.Unmarshal(raw, &s) != nil || len(k) != 32 || !ed25519.Verify(k, s.Body, s.Sig) || json.Unmarshal(s.Body, &m) != nil || m.Files["HomeSing.json"] == "" || len(m.Files) > 12 {
		return m, errors.New("signature")
	}
	return
}
func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func (src Source) stage(dir string, online bool, floor int64, cache string) (Meta, error) {
	var b []byte
	var e error
	if online {
		b, e = request(src.Root + "HomeSing.sig?t=" + strconv.FormatInt(time.Now().Unix()/300, 10))
	} else {
		b, e = os.ReadFile(filepath.Join(dir, "HomeSing.sig"))
	}
	if e != nil {
		return Meta{}, e
	}
	m, e := src.verify(b)
	if e != nil {
		return m, e
	}
	if online && (m.Time < floor || m.Time > time.Now().Unix()+600 || time.Now().Unix()-m.Time > 7*86400) {
		return m, errors.New("timestamp")
	}
	if online && m.Time == floor {
		return m, nil
	}
	total := 0
	for f, h := range m.Files {
		if strings.ContainsAny(f, "?#%\\") || len(h) != 64 || len(f) > 80 || filepath.Base(f) != f || !(strings.HasSuffix(f, ".srs") || f == "HomeSing.json") {
			return m, errors.New("path")
		}
		dest := filepath.Join(dir, f)
		v, _ := os.ReadFile(dest)
		if digest(v) == h {
			total += len(v)
			if total > 1536<<10 {
				return m, errors.New("budget")
			}
			continue
		}
		if !online {
			return m, errors.New("hash")
		}
		if cache != "" {
			v, _ = os.ReadFile(filepath.Join(cache, f))
		}
		if digest(v) != h {
			base := m.Base
			if f == "HomeSing.json" {
				base = src.Root
			}
			v, e = request(base + f + "?v=" + h[:min(len(h), 16)])
			if e != nil || digest(v) != h {
				return m, errors.New("download " + f)
			}
		}
		total += len(v)
		if total > 1536<<10 {
			return m, errors.New("budget")
		}
		if e = os.WriteFile(dest, v, 0600); e != nil {
			return m, e
		}
	}
	if online {
		e = os.WriteFile(filepath.Join(dir, "HomeSing.sig"), b, 0600)
	}
	return m, e
}
func create(dir string, prefs Settings, hist *urltest.HistoryStorage) (instance *box.Box, err error) {
	defer func() {
		if recover() != nil {
			instance = nil
			err = errors.New("invalid profile")
		}
	}()
	i := inbound.NewRegistry()
	inbound.Register(i, "direct", newEntry)
	inbound.Register(i, "redirect", inspectedRedirect)
	o := outbound.NewRegistry()
	direct.RegisterOutbound(o)
	group.RegisterSelector(o)
	group.RegisterURLTest(o)
	vless.RegisterOutbound(o)
	trojan.RegisterOutbound(o)
	shadowsocks.RegisterOutbound(o)
	hysteria2.RegisterOutbound(o)
	d := dns.NewTransportRegistry()
	transport.RegisterUDP(d)
	fakeip.RegisterTransport(d)
	ctx := box.Context(context.Background(), i, o, endpoint.NewRegistry(), d, service.NewRegistry(), certificate.NewRegistry())
	if hist != nil {
		ctx = svc.ContextWithPtr(ctx, hist)
	}
	b, e := os.ReadFile(filepath.Join(dir, "HomeSing.json"))
	if e != nil {
		return nil, e
	}
	var cfg map[string]any
	if e = json.Unmarshal(b, &cfg); e != nil {
		return nil, e
	}
	if len(cfg["inbounds"].([]any)) != 2 {
		return nil, invalid
	}
	for _, item := range cfg["inbounds"].([]any) {
		x := item.(obj)
		if x["tag"] == "dns-in" && x["type"] == "direct" {
			x["listen"] = "127.0.0.1"
		} else if x["tag"] != "tcp-in" || x["type"] != "redirect" {
			return nil, invalid
		}
	}
	if e = customize(cfg, prefs); e != nil {
		return nil, e
	}
	host, port, e := net.SplitHostPort(upstream)
	if e != nil || !net.ParseIP(host).IsLoopback() {
		return nil, errors.New("upstream")
	}
	p, e := strconv.Atoi(port)
	if e != nil || p <= 0 || p > 65535 || p == 1168 {
		return nil, errors.New("port")
	}
	srv := cfg["dns"].(map[string]any)["servers"].([]any)[0].(map[string]any)
	srv["server"] = host
	srv["server_port"] = p
	for _, r := range cfg["route"].(map[string]any)["rule_set"].([]any) {
		a := r.(map[string]any)
		a["path"] = filepath.Join(dir, filepath.Base(a["path"].(string)))
	}
	cfg["experimental"] = map[string]any{"cache_file": map[string]any{"enabled": true, "store_fakeip": true, "cache_id": prefs.feed().scope(), "path": filepath.Join(run, "cache.db")}}
	b, _ = json.Marshal(cfg)
	opts, e := sj.UnmarshalExtendedContext[option.Options](ctx, b)
	if e != nil {
		return nil, e
	}
	return box.New(box.Options{Context: ctx, Options: opts})
}
func start(dir string, prefs Settings) error {
	hist := urltest.NewHistoryStorage()
	b, e := create(dir, prefs, hist)
	if e != nil {
		return e
	}
	b.Router().AppendTracker(meter{})
	if e = b.Start(); e != nil {
		b.Close()
		return e
	}
	engine = b
	activeHistory = hist
	restoreChoices(prefs)
	loadGuards(prefs)
	return nil
}
func probe(o adapter.Outbound) bool {
	for _, h := range []string{"www.gstatic.com", "cp.cloudflare.com"} {
		t := &http.Transport{DisableKeepAlives: true, DialContext: func(c context.Context, n, a string) (net.Conn, error) {
			return o.DialContext(c, n, M.ParseSocksaddr(a))
		}}
		c := http.Client{Timeout: 9 * time.Second, Transport: t, CheckRedirect: client.CheckRedirect}
		r, e := c.Get("https://" + h + "/generate_204")
		if e == nil {
			r.Body.Close()
			if r.StatusCode == 204 {
				return true
			}
		}
	}
	return false
}
