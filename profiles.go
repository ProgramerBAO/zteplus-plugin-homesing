// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go.yaml.in/yaml/v3"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type obj = map[string]any
type Settings struct {
	Label     string
	Floor     int64
	Others    []Feed
	Mode, URL string
	Source    Source
	Minutes   int
	Rules     []Policy
	Groups    []Pool
	Quota     string
}
type Pool struct {
	Name  string
	Nodes []string
	Auto  bool
}
type Policy struct{ Domain, Target string }

var invalid = errors.New("格式或协议不支持，请检查配置")
var domain = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,250}[a-zA-Z0-9])?$")

func validateSource(s Source) bool {
	u, e := url.Parse(s.Root)
	b, err := base64.StdEncoding.DecodeString(s.Key)
	return e == nil && err == nil && len(b) == 32 && u.Scheme == "https" && u.Host == "gist.githubusercontent.com" && u.User == nil && regexp.MustCompile("^/[a-zA-Z0-9_-]+/[a-fA-F0-9]+/raw/$").MatchString(u.Path) && u.RawQuery == "" && u.Fragment == ""
}
func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range []string{"100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "64:ff9b::/96", "2002::/16"} {
		if netip.MustParsePrefix(p).Contains(ip) {
			return false
		}
	}
	return true
}
func subscription(raw string) ([]byte, string, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || len(raw) > 4096 {
		return nil, "", invalid
	}
	t := publicTransport()
	c := http.Client{Transport: t, CheckRedirect: client.CheckRedirect, Timeout: 24 * time.Second}
	req, _ := http.NewRequest("GET", raw, nil)
	req.Header.Set("User-Agent", "Clash.Meta HomeSing/0.2")
	r, e := c.Do(req)
	if e != nil {
		return nil, "", errors.New("订阅连接失败")
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, "", fmt.Errorf("订阅返回 HTTP %d", r.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 512<<10))
	if e != nil || len(b) >= 512<<10 {
		return nil, "", invalid
	}
	q := r.Header.Get("Subscription-Userinfo")
	if !regexp.MustCompile("^[a-zA-Z0-9 ;=]{0,200}$").MatchString(q) {
		q = ""
	}
	return b, q, nil
}
func decode(s string) string {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding, base64.URLEncoding} {
		if b, e := enc.DecodeString(s); e == nil {
			return string(b)
		}
	}
	return ""
}
func str(o obj, k string) string { x, _ := o[k].(string); return x }
func links(raw string) []obj {
	if !strings.Contains(raw, "://") {
		raw = decode(strings.TrimSpace(raw))
	}
	var a []obj
	for _, l := range strings.Fields(raw) {
		u, e := url.Parse(l)
		if e != nil || u.User == nil {
			continue
		}
		q := u.Query()
		o := obj{"name": u.Fragment, "type": u.Scheme, "server": u.Hostname(), "port": u.Port(), "sni": q.Get("sni"), "flow": q.Get("flow"), "network": q.Get("type"), "tls": q.Get("security") == "tls", "skip-cert-verify": q.Get("insecure") == "1" || q.Get("allowInsecure") == "1"}
		if q.Get("insecure") == "true" || q.Get("allowInsecure") == "true" || q.Get("security") == "reality" || q.Get("obfs") != "" || q.Get("pinSHA256") != "" {
			continue
		}
		if u.Scheme == "vless" {
			o["uuid"] = u.User.Username()
		} else if u.Scheme == "ss" {
			k, v, ok := strings.Cut(decode(u.User.Username()), ":")
			if !ok || q.Get("plugin") != "" {
				continue
			}
			o["cipher"] = k
			o["password"] = v
		} else {
			o["password"] = u.User.Username()
		}
		a = append(a, o)
	}
	return a
}
func convert(o obj) (obj, error) {
	typ := str(o, "type")
	if typ == "hy2" {
		typ = "hysteria2"
	}
	if typ == "ss" {
		typ = "shadowsocks"
	}
	host := str(o, "server")
	port := o["server_port"]
	if port == nil {
		port = o["port"]
	}
	p, e := strconv.Atoi(fmt.Sprint(port))
	if ip, e := netip.ParseAddr(host); e == nil && !public(ip) {
		return nil, invalid
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".local") {
		return nil, invalid
	}
	if e != nil || p < 1 || p > 65535 || (!domain.MatchString(host) && net.ParseIP(host) == nil) || o["skip-cert-verify"] == true || o["plugin"] != nil || o["reality-opts"] != nil || o["obfs"] != nil || o["transport"] != nil {
		return nil, invalid
	}
	if n := str(o, "network"); n != "" && n != "tcp" {
		return nil, invalid
	}
	x := obj{"type": typ, "server": host, "server_port": p}
	if typ == "vless" {
		if str(o, "uuid") == "" {
			return nil, invalid
		}
		x["uuid"] = o["uuid"]
		if str(o, "flow") != "" {
			x["flow"] = o["flow"]
		}
	} else if typ == "trojan" || typ == "hysteria2" || typ == "shadowsocks" {
		if str(o, "password") == "" {
			return nil, invalid
		}
		x["password"] = o["password"]
		if typ == "shadowsocks" {
			m := str(o, "method")
			if m == "" {
				m = str(o, "cipher")
			}
			if m == "" || m == "none" {
				return nil, invalid
			}
			x["method"] = m
			return x, nil
		}
	} else {
		return nil, invalid
	}
	t, _ := o["tls"].(obj)
	if t["insecure"] == true || t["reality"] != nil || t["certificate_path"] != nil {
		return nil, invalid
	}
	if typ == "vless" && o["tls"] != true && t["enabled"] != true {
		return nil, invalid
	}
	tls := obj{"enabled": true}
	for _, k := range []string{"server_name", "alpn", "certificate_public_key_sha256"} {
		if t[k] != nil {
			tls[k] = t[k]
		}
	}
	for _, k := range []string{"sni", "servername"} {
		if str(o, k) != "" {
			tls["server_name"] = o[k]
		}
	}
	x["tls"] = tls
	return x, nil
}
func localProfile(b []byte) ([]byte, error) {
	if len(b) > 512<<10 {
		return nil, invalid
	}
	var input struct {
		Proxies   []obj
		Outbounds []obj
	}
	if json.Unmarshal(b, &input) != nil {
		if strings.Contains(string(b), "proxies:") {
			if yaml.Unmarshal(b, &input) != nil {
				return nil, invalid
			}
		} else {
			input.Proxies = links(string(b))
		}
	}
	var names, servers []string
	var outs []any
	seen := map[string]bool{}
	tags := map[string]bool{"AUTO": true, "PROXY": true, "DIRECT": true}
	for _, o := range append(input.Proxies, input.Outbounds...) {
		x, e := convert(o)
		if e != nil {
			continue
		}
		v, _ := json.Marshal(x)
		h := digest(v)
		if seen[h] {
			continue
		}
		seen[h] = true
		name := str(o, "name")
		if name == "" {
			name = str(o, "tag")
		}
		if name == "" || len(name) > 100 || strings.Contains(name, "://") {
			name = fmt.Sprintf("Node %d", len(names)+1)
		}
		if len(names) >= 128 {
			return nil, invalid
		}
		if name == "REJECT" {
			name += "+"
		}
		for tags[name] {
			name += "+"
		}
		tags[name] = true
		x["tag"] = name
		names = append(names, name)
		outs = append(outs, x)
		servers = append(servers, str(o, "server"))
	}
	if len(names) == 0 || len(names) > 128 {
		return nil, errors.New("需要 1–128 个兼容节点，已跳过不支持或不安全的配置")
	}
	outs = append(outs, obj{"type": "direct", "tag": "DIRECT"}, obj{"type": "urltest", "tag": "AUTO", "outbounds": names, "interval": "15m", "tolerance": 60}, obj{"type": "selector", "tag": "PROXY", "outbounds": append([]string{"AUTO"}, names...)})
	d := []any{obj{"domain": servers, "server": "host"}, obj{"domain_suffix": []string{"cn", "lan", "local", "home.arpa", "tailscale.com", "ts.net", "baidu.com", "qq.com", "taobao.com", "jd.com", "bilibili.com", "alipay.com", "weixin.com", "163.com"}, "server": "host"}, obj{"query_type": "A", "server": "fake", "rewrite_ttl": 30}, emptyAnswer()}
	return json.Marshal(obj{"log": obj{"disabled": true}, "outbounds": outs,
		"dns":      obj{"servers": []any{obj{"type": "udp", "tag": "host"}, obj{"type": "fakeip", "tag": "fake", "inet4_range": "198.19.0.0/16"}}, "rules": d, "final": "host", "cache_capacity": 2048},
		"inbounds": []any{obj{"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 1168}, obj{"type": "redirect", "tag": "tcp-in", "listen": "0.0.0.0", "listen_port": 17968}},
		"route":    obj{"default_domain_resolver": "host", "final": "PROXY", "rule_set": []any{}, "rules": []any{obj{"inbound": "dns-in", "action": "hijack-dns"}, obj{"inbound": "tcp-in", "domain_regex": []string{".+"}, "invert": true, "action": "reject"}}}})
}
func emptyAnswer() obj {
	return obj{"query_type": []string{"AAAA", "HTTPS", "SVCB"}, "action": "predefined", "rcode": "NOERROR"}
}
func customize(c obj, p Settings) error {
	if len(p.Groups) > 16 || len(p.Rules) > 256 {
		return invalid
	}
	outs := c["outbounds"].([]any)
	tags := map[string]bool{}
	nodes := map[string]bool{}
	for _, v := range outs {
		o := v.(obj)
		tag := str(o, "tag")
		tags[tag] = true
		if o["server"] != nil {
			nodes[tag] = true
		}
	}
	missing := map[string]bool{}
	for _, g := range p.Groups {
		if g.Name == "REJECT" || tags[g.Name] || missing[g.Name] || g.Name == "" || len(g.Name) > 64 || len(g.Nodes) == 0 || len(g.Nodes) > 128 {
			return invalid
		}
		var available []string
		for _, n := range g.Nodes {
			if nodes[n] {
				available = append(available, n)
			}
		}
		if len(available) == 0 {
			missing[g.Name] = true
			continue
		}
		g.Nodes = available
		t := obj{"tag": g.Name, "type": "selector", "outbounds": g.Nodes}
		if g.Auto {
			t["type"] = "urltest"
			t["interval"] = "15m"
		}
		outs = append(outs, t)
		tags[g.Name] = true
	}
	c["outbounds"] = outs
	d := c["dns"].(obj)
	r := c["route"].(obj)
	dr := d["rules"].([]any)
	rr := r["rules"].([]any)
	var ds, rs []any
	for _, x := range p.Rules {
		if !domain.MatchString(x.Domain) || strings.Contains(x.Domain, "..") {
			return invalid
		}
		if x.Target == "DIRECT" {
			ds = append(ds, obj{"domain_suffix": x.Domain, "server": "host"})
			continue
		}
		if x.Target == "REJECT" || missing[x.Target] || !tags[x.Target] {
			ds = append(ds, obj{"domain_suffix": x.Domain, "action": "reject"})
			continue
		}

		z := emptyAnswer()
		z["domain_suffix"] = x.Domain
		ds = append(ds, obj{"domain_suffix": x.Domain, "query_type": "A", "server": "fake", "rewrite_ttl": 30}, z)
		rs = append(rs, obj{"domain_suffix": x.Domain, "outbound": x.Target})
	}
	pos := 0
	if len(dr) > 0 && dr[0].(obj)["domain"] != nil {
		pos = 1
	}
	d["rules"] = append(dr[:pos:pos], append(ds, dr[pos:]...)...)
	r["rules"] = append(rr[:2:2], append(rs, rr[2:]...)...)
	for _, v := range c["inbounds"].([]any) {
		o := v.(obj)
		env := "RPKG_PLUGIN_DNS_PORT"
		if o["tag"] == "tcp-in" {
			env = "RPKG_REDIRECT_TCP_PORT"
			ip := net.ParseIP(os.Getenv("RPKG_LAN_IP"))
			if ip == nil || ip.To4() == nil || ip.IsUnspecified() {
				o["listen"] = "127.0.0.1"
			} else {
				o["listen"] = ip.String()
			}
		}
		if n, e := strconv.Atoi(os.Getenv(env)); e == nil && n > 0 {
			o["listen_port"] = n
		}
	}
	return nil
}

func publicTransport() *http.Transport {
	return &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
		h, p, _ := net.SplitHostPort(a)
		ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		for _, ip := range ips {
			if public(ip) {
				d := net.Dialer{Timeout: 6 * time.Second}
				c, e := d.DialContext(ctx, n, net.JoinHostPort(ip.String(), p))
				if e == nil {
					return c, nil
				}
			}
		}
		return nil, invalid
	}}
}
