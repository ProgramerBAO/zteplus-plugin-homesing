// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	md "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	wire "github.com/sagernet/sing-box/protocol/dns"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type FilterConfig struct {
	Independent, Anti, Black, Forget, Inspect bool
	Custom                                    string
	Hours                                     int
	Allow, Deny                               []string
}
type filterState struct {
	Config  FilterConfig
	Updated int64
	Counts  [3]int
	keys    []uint64
}

var current atomic.Pointer[filterState]
var filterLock sync.Mutex
var filterStats = struct {
	sync.Mutex
	seen, blocked, inspected, denied uint64
	diag                             inspectionStats
	events                           []hitEvent
	recent                           [512]string
	pos                              int
	message                          string
	attempt                          int64
}{}

const antiURL = "https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-clash.yaml"
const blackURL = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Advertising/Advertising_Domain.yaml"
const ruleLimit = 550000

func (c FilterConfig) sources() [3]string {
	s := [3]string{"", "", c.Custom}
	if c.Anti {
		s[0] = antiURL
	}
	if c.Black {
		s[1] = blackURL
	}
	return s
}
func cleanName(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if !strings.Contains(s, ".") || len(s) > 253 || net.ParseIP(s) != nil {
		return ""
	}
	for _, part := range strings.Split(s, ".") {
		if len(part) > 63 || !domain.MatchString(part) {
			return ""
		}
	}
	return s
}
func (c *FilterConfig) validate() error {
	if c.Hours != 6 && c.Hours != 12 && c.Hours != 24 && c.Hours != 72 {
		return invalid
	}
	if c.Custom != "" {
		u, e := url.Parse(c.Custom)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(c.Custom) > 2048 || (u.Port() != "" && u.Port() != "443") {
			return errors.New("仅支持公网 HTTPS 443 规则地址")
		}
	}
	for _, list := range [][]string{c.Allow, c.Deny} {
		if len(list) > 512 {
			return errors.New("每份名单最多 512 行")
		}
		for i, d := range list {
			list[i] = cleanName(d)
			if list[i] == "" {
				return fmt.Errorf("名单第 %d 行域名无效", i+1)
			}
		}
	}
	return nil
}

// High bit separates exact names and suffixes. Sorted fingerprints bound
// memory without keeping hundreds of thousands of strings alive.
func fingerprint(d string, exact bool) uint64 {
	h := sha256.Sum256([]byte(d))
	k := binary.LittleEndian.Uint64(h[:8]) >> 1
	if exact {
		k |= 1 << 63
	}
	return k
}
func parseFeed(r io.Reader, keys *[]uint64) error {
	limited := &io.LimitedReader{R: r, N: 14 << 20}
	scan := bufio.NewScanner(limited)
	start := len(*keys)
	bad := 0
	for scan.Scan() {
		s := strings.TrimSpace(scan.Text())
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "!") || s == "payload:" {
			continue
		}
		exact := false
		switch {
		case strings.HasPrefix(s, "- "):
			s = strings.Trim(strings.TrimSpace(s[2:]), "'\"")
			exact = !strings.HasPrefix(s, "+.")
		case strings.HasPrefix(s, "||") && strings.HasSuffix(s, "^"):
			s = s[2 : len(s)-1]
		case strings.HasPrefix(s, "0.0.0.0 ") || strings.HasPrefix(s, "127.0.0.1 ") || strings.HasPrefix(s, ":: "):
			s = strings.Fields(s)[1]
			exact = true
		case strings.HasPrefix(s, "DOMAIN-SUFFIX,"):
			s = strings.Split(s, ",")[1]
		case strings.HasPrefix(s, "DOMAIN,"):
			s = strings.Split(s, ",")[1]
			exact = true
		}
		d := cleanName(strings.TrimPrefix(s, "+."))
		if d == "" {
			bad++
			continue
		}
		if len(*keys) >= ruleLimit {
			return errors.New("合计超过 55 万条规则")
		}
		*keys = append(*keys, fingerprint(d, exact))
	}
	n := len(*keys) - start
	if scan.Err() != nil || limited.N <= 0 || n < 1 || bad > n/10 {
		return errors.New("规则为空、截断、过大或格式不支持")
	}
	return nil
}

// Only the two built-in public resources may use a selector. A
// user-supplied URL must always pass the pinned public-IP dialer.
func presetDial(ctx context.Context, network, addr string) (net.Conn, error) {
	if addr != "raw.githubusercontent.com:443" {
		return nil, invalid
	}
	mu.RLock()
	var out adapter.Outbound
	if engine != nil {
		for _, o := range engine.Outbound().Outbounds() {
			if o.Type() == "selector" {
				out = o
				break
			}
		}
	}
	mu.RUnlock()
	if out == nil {
		return nil, errors.New("no selector")
	}
	return out.DialContext(ctx, network, M.ParseSocksaddr(addr))
}
func downloadFeed(raw string, keys *[]uint64) error {
	before := len(*keys)
	t := publicTransport()
	t.TLSHandshakeTimeout = 8 * time.Second
	t.ResponseHeaderTimeout = 10 * time.Second
	err := getFeed(t, raw, keys)
	if err == nil || raw != antiURL && raw != blackURL {
		return err
	}
	*keys = (*keys)[:before]
	retry := &http.Transport{DisableKeepAlives: true, DialContext: presetDial, TLSHandshakeTimeout: 12 * time.Second}
	if e := getFeed(retry, raw, keys); e != nil {
		return fmt.Errorf("直连%v，策略组%v", err, e)
	}
	return nil
}
func getFeed(t *http.Transport, raw string, keys *[]uint64) error {
	c := http.Client{Transport: t, Timeout: 80 * time.Second, CheckRedirect: client.CheckRedirect}
	resp, e := c.Get(raw)
	if e != nil {
		if errors.Is(e, invalid) {
			return errors.New("无法连接公网地址")
		}
		if errors.Is(e, context.DeadlineExceeded) {
			return errors.New("超时")
		}
		if errors.Is(e, io.EOF) {
			return errors.New("连接被关闭")
		}
		return errors.New("连接失败")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return parseFeed(resp.Body, keys)
}
func (f *filterState) lookup(d string) (string, bool) {
	if f == nil || !f.Config.Independent {
		return "原生模式 · 插件不额外拦截", false
	}
	for _, l := range []struct {
		names []string
		deny  bool
		label string
	}{{f.Config.Allow, false, "白名单"}, {f.Config.Deny, true, "黑名单"}} {
		for _, n := range l.names {
			if d == n || strings.HasSuffix(d, "."+n) {
				return l.label + " · " + n, l.deny
			}
		}
	}
	if len(f.keys) > 0 {
		if _, ok := slices.BinarySearch(f.keys, fingerprint(d, true)); ok {
			return "订阅精确匹配 · " + d, true
		}
		for n := d; strings.Contains(n, "."); {
			if _, ok := slices.BinarySearch(f.keys, fingerprint(n, false)); ok {
				return "订阅后缀 · " + n, true
			}
			_, n, _ = strings.Cut(n, ".")
		}
	}
	return "未命中独立规则", false
}
func (f *filterState) refresh(fetch func(string, *[]uint64) error) error {
	src := f.Config.sources()
	if !f.Config.Independent || src == [3]string{} {
		return nil
	}
	f.keys = make([]uint64, 0, ruleLimit)
	for i, u := range src {
		if u == "" {
			continue
		}
		before := len(f.keys)
		if e := fetch(u, &f.keys); e != nil {
			return fmt.Errorf("%s · %w", []string{"Anti-AD", "AdBlackDomain", "自定义"}[i], e)
		}
		n := len(f.keys) - before
		if i == 0 && n < 50000 || i == 1 && n < 180000 {
			return errors.New("预设规则异常缩减")
		}
		f.Counts[i] = n
	}
	slices.Sort(f.keys)
	f.keys = slices.Compact(f.keys)
	if len(f.keys) < ruleLimit/2 {
		f.keys = slices.Clone(f.keys)
	}
	guard := filterState{Config: FilterConfig{Independent: true}, keys: f.keys}
	for _, name := range []string{"gist.githubusercontent.com", "raw.githubusercontent.com", "github.com", "www.baidu.com", "www.apple.com", "www.google.com", "qq.com", "home.arpa", "co.uk", "com.cn", "tailscale.com"} {
		if _, hit := guard.lookup(name); hit {
			return errors.New("订阅命中关键域名，已拒绝")
		}
	}
	f.Updated = time.Now().Unix()
	return nil
}

// Commit metadata and index together. On a failed download or write,
// readers keep the immutable old snapshot, including its previous settings.
func (f *filterState) save(path string) error {
	var st syscall.Statfs_t
	if len(f.keys) > 0 && (syscall.Statfs(filepath.Dir(path), &st) != nil || uint64(st.Bavail)*uint64(st.Bsize) < uint64(8*len(f.keys)+5<<20)) {
		return errors.New("存储余量不足，保留原设置")
	}
	out, e := os.OpenFile(path+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer os.Remove(path + ".tmp")
	w := bufio.NewWriterSize(out, 32768)
	h := sha256.New()
	both := io.MultiWriter(w, h)
	if e = json.NewEncoder(both).Encode(f); e == nil {
		var b [8]byte
		for _, k := range f.keys {
			binary.LittleEndian.PutUint64(b[:], k)
			if _, e = both.Write(b[:]); e != nil {
				break
			}
		}
	}
	if e == nil {
		_, e = w.Write(h.Sum(nil))
	}
	if e == nil {
		e = w.Flush()
	}
	if e == nil {
		e = out.Sync()
	}
	closeErr := out.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(path+".tmp", path)
}
func readFilter(path string) (*filterState, error) {
	info, e := os.Stat(path)
	if e != nil {
		return nil, e
	}
	if info.Size() < 34 || info.Size() > 6<<20 {
		return nil, invalid
	}
	b, e := os.ReadFile(path)
	if e != nil || len(b) < 34 {
		return nil, invalid
	}
	payload := b[:len(b)-32]
	h := sha256.Sum256(payload)
	if string(h[:]) != string(b[len(payload):]) {
		return nil, invalid
	}
	i := bytes.IndexByte(payload, '\n')
	var f filterState
	if i < 0 || json.Unmarshal(payload[:i], &f) != nil || f.Config.validate() != nil {
		return nil, invalid
	}
	raw := payload[i+1:]
	if len(raw)%8 != 0 || len(raw) > 8*ruleLimit {
		return nil, invalid
	}
	f.keys = make([]uint64, len(raw)/8)
	for j := range f.keys {
		f.keys[j] = binary.LittleEndian.Uint64(raw[j*8:])
	}
	return &f, nil
}
func filterFile() string { return filepath.Join(data, "dns-filter.bin") }
func beginFilter(c FilterConfig, force, auto bool) error {
	if !filterLock.TryLock() {
		return errors.New("规则正在更新")
	}
	old := current.Load()
	if auto || force {
		c = old.Config
		c.Allow = slices.Clone(c.Allow)
		c.Deny = slices.Clone(c.Deny)
	}
	if auto && (!c.Independent || c.sources() == [3]string{} || time.Now().Unix()-old.Updated < int64(c.Hours)*3600) {
		filterLock.Unlock()
		return nil
	}
	if c.Forget {
		c.Custom = ""
		c.Forget = false
	} else if c.Custom == "" {
		c.Custom = old.Config.Custom
	}
	if err := c.validate(); err != nil {
		filterLock.Unlock()
		return err
	}
	filterStats.Lock()
	filterStats.message = "更新中"
	filterStats.attempt = time.Now().Unix()
	filterStats.Unlock()
	go func() {
		defer filterLock.Unlock()
		next := &filterState{Config: c}
		var err error
		if c.Independent && old.Config.Independent && old.Config.sources() == c.sources() && !force && !auto {
			next.keys, next.Counts, next.Updated = old.keys, old.Counts, old.Updated
		} else {
			err = next.refresh(downloadFeed)
		}
		if err == nil {
			err = next.save(filterFile())
		}
		filterStats.Lock()
		defer filterStats.Unlock()
		if err != nil {
			filterStats.message = "更新失败，保留旧设置"
			if _, ok := err.(*os.PathError); !ok {
				filterStats.message += " · " + err.Error()
			}
			return
		}
		current.Store(next)
		filterStats.message = "已应用"
	}()
	return nil
}
func initFilter() {
	f, e := readFilter(filterFile())
	if e != nil {
		f = &filterState{Config: FilterConfig{Hours: 24}}
		if !os.IsNotExist(e) {
			filterStats.message = "缓存异常，已回退原生模式"
		}
	}
	current.Store(f)
	go func() {
		for range time.Tick(time.Minute) {
			filterStats.Lock()
			retry := filterStats.attempt + 1800
			filterStats.Unlock()
			if time.Now().Unix() >= retry {
				beginFilter(FilterConfig{}, false, true)
			}
		}
	}()
}
func filterStatus(reset bool) obj {
	filterStats.Lock()
	defer filterStats.Unlock()
	if reset {
		filterStats.diag = inspectionStats{}
		filterStats.pos = 0
		filterStats.inspected = 0
		filterStats.denied = 0
		filterStats.events = nil
		filterStats.recent = [512]string{}
		filterStats.seen = 0
		filterStats.blocked = 0
	}
	type rank struct {
		Name string
		Hits int
	}
	counts := map[string]int{}
	for _, s := range filterStats.recent {
		if s != "" {
			counts[s]++
		}
	}
	var top []rank
	for n, v := range counts {
		top = append(top, rank{n, v})
	}
	slices.SortFunc(top, func(a, b rank) int {
		if a.Hits == b.Hits {
			return strings.Compare(a.Name, b.Name)
		}
		return b.Hits - a.Hits
	})
	f := current.Load()
	c := f.Config
	has := c.Custom != ""
	c.Custom = ""
	return obj{"diag": filterStats.diag, "dnsDenied": filterStats.blocked - filterStats.denied, "events": filterStats.events, "inspected": filterStats.inspected, "denied": filterStats.denied, "config": c, "custom": has, "seen": filterStats.seen, "blocked": filterStats.blocked, "top": top[:min(8, len(top))], "rules": len(f.keys), "counts": f.Counts, "updated": f.Updated, "message": filterStats.message, "attempt": filterStats.attempt}
}

// Wrap only the loopback DNS inbound. Outbound node resolution and the
// transparent TCP inbound stay on the original router.
type dnsGate struct{ adapter.DNSRouter }

func (g dnsGate) ExchangeAsync(ctx context.Context, q *md.Msg, o adapter.DNSQueryOptions, cb func(*md.Msg, error)) {
	if len(q.Question) == 1 {
		name := strings.ToLower(strings.TrimSuffix(q.Question[0].Name, "."))
		_, hit := current.Load().lookup(name)
		filterStats.Lock()
		filterStats.seen++
		if hit {
			filterStats.blocked++
			filterStats.recent[filterStats.pos] = name
			filterStats.pos = (filterStats.pos + 1) % len(filterStats.recent)
		}
		filterStats.Unlock()
		if hit {
			resp := new(md.Msg).SetRcode(q, md.RcodeNameError)
			resp.RecursionAvailable = true
			cb(resp, nil)
			return
		}
	}
	g.DNSRouter.ExchangeAsync(ctx, q, o, cb)
}

type dnsEntry struct {
	adapter.Router
	gate dnsGate
}

func newEntry(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, o option.DirectInboundOptions) (adapter.Inbound, error) {
	if tag != "dns-in" {
		return nil, invalid
	}
	return direct.NewInbound(ctx, &dnsEntry{r, dnsGate{service.FromContext[adapter.DNSRouter](ctx)}}, l, tag, o)
}
func (d *dnsEntry) RouteConnectionEx(ctx context.Context, c net.Conn, m adapter.InboundContext, done N.CloseHandlerFunc) {
	m.Network = N.NetworkTCP
	go func() {
		err := N.ReportConnHandshakeSuccess(c, c)
		if err == nil {
			err = wire.NewDNSConnection(ctx, d.gate, c, m)
		}
		N.CloseOnHandshakeFailure(c, done, err)
	}()
}
func (d *dnsEntry) RoutePacketConnectionEx(ctx context.Context, c N.PacketConn, m adapter.InboundContext, done N.CloseHandlerFunc) {
	m.Network = N.NetworkUDP
	go func() {
		err := N.ReportPacketConnHandshakeSuccess(c, nil)
		if err == nil {
			err = wire.NewDNSPacketConnection(ctx, d.gate, c, nil, m)
		}
		N.CloseOnHandshakeFailure(c, done, err)
	}()
}
func hostProbe(name string) string {
	port := os.Getenv("RPKG_DNS_PORT")
	if port == "" {
		port = "1054"
	}
	q := new(md.Msg).SetQuestion(md.Fqdn(name), md.TypeA)
	r, elapsed, e := (&md.Client{Timeout: 2500 * time.Millisecond}).Exchange(q, net.JoinHostPort("127.0.0.1", port))
	if e != nil {
		return "无法连接宿主 DNS"
	}
	return fmt.Sprintf("%s · %d 条应答 · %d ms", md.RcodeToString[r.Rcode], len(r.Answer), elapsed.Milliseconds())
}
