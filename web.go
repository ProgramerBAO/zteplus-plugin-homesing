// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group"
	tun "github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed index.html
var html string

//go:embed app.js
var js string

type meter struct{}
type flow struct {
	net.Conn
	Peer, Host, Via string
	Since           int64
	U, D            atomic.Uint64
}

var flows sync.Map
var up, down, count atomic.Uint64

func (f *flow) Read(b []byte) (int, error) {
	n, e := f.Conn.Read(b)
	up.Add(uint64(n))
	f.U.Add(uint64(n))
	return n, e
}
func (f *flow) Write(b []byte) (int, error) {
	n, e := f.Conn.Write(b)
	down.Add(uint64(n))
	f.D.Add(uint64(n))
	return n, e
}
func (f *flow) Close() error { flows.Delete(f); return f.Conn.Close() }
func (meter) RoutedConnection(_ context.Context, c net.Conn, m adapter.InboundContext, r adapter.Rule, o adapter.Outbound) net.Conn {
	if m.Inbound != "tcp-in" || o == nil {
		return c
	}
	f := &flow{Conn: c, Peer: m.Source.Addr.String(), Host: m.Domain, Via: o.Tag(), Since: time.Now().Unix()}
	if f.Host == "" {
		f.Host = m.Destination.AddrString()
	}
	count.Add(1)
	flows.Store(f, true)
	return f
}
func (meter) RoutedPacketConnection(_ context.Context, c N.PacketConn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	return c
}
func (meter) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

var boot = time.Now()
var results = map[string]int{}
var probing bool

func measure(tag string) bool {
	if !operation.TryLock() {
		return false
	}
	mu.Lock()
	var list []adapter.Outbound
	if engine != nil {
		for _, o := range engine.Outbound().Outbounds() {
			if o.Type() != "selector" && o.Type() != "urltest" && o.Type() != "direct" && (tag == "" || tag == o.Tag()) {
				list = append(list, o)
			}
		}
	}
	if len(list) == 0 {
		mu.Unlock()
		operation.Unlock()
		return false
	}
	probing = true
	mu.Unlock()
	go func() {
		defer operation.Unlock()
		var wg sync.WaitGroup
		sem := make(chan bool, 3)
		for _, o := range list {
			sem <- true
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				t := time.Now()
				v := -1
				if probe(o) {
					v = max(1, int(time.Since(t).Milliseconds()))
				}
				mu.Lock()
				results[o.Tag()] = v
				mu.Unlock()
			}()
		}
		wg.Wait()
		mu.Lock()
		probing = false
		history = append([]string{time.Now().UTC().Format("15:04:05") + "  出口测试完成"}, history...)
		if len(history) > 24 {
			history = history[:24]
		}
		mu.Unlock()
	}()
	return true
}
func snapshot(w http.ResponseWriter) {
	mu.RLock()
	defer mu.RUnlock()
	nodes, groups, live := []obj{}, []obj{}, []obj{}
	if engine != nil {
		for _, o := range engine.Outbound().Outbounds() {
			if g, ok := o.(interface {
				Selected(string) adapter.Outbound
				All() []string
			}); ok {
				sel := ""
				if x := g.Selected("tcp"); x != nil {
					sel = x.Tag()
				}
				groups = append(groups, obj{"name": o.Tag(), "kind": o.Type(), "members": g.All(), "selected": sel})
			} else if o.Type() != "direct" {
				nodes = append(nodes, obj{"name": o.Tag(), "kind": o.Type(), "ms": results[o.Tag()]})
			}
		}
	}
	num := 0
	flows.Range(func(k, v any) bool {
		f := k.(*flow)
		num++
		if len(live) < 80 {
			live = append(live, obj{"src": f.Peer, "host": f.Host, "via": f.Via, "up": f.U.Load(), "down": f.D.Load(), "at": f.Since})
		}
		return true
	})
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	var info struct {
		Route struct {
			Rules   []json.RawMessage
			RuleSet []struct{ Tag string } `json:"rule_set"`
		}
		DNS struct{ Rules []json.RawMessage }
	}
	if last != "" {
		load(filepath.Join(last, "HomeSing.json"), &info)
	}
	var prev Settings
	hasPrev := load(filepath.Join(other(), "settings.json"), &prev) == nil
	json.NewEncoder(w).Encode(obj{"feeds": library(prefs), "mode": prefs.Mode, "quota": prefs.Quota, "minutes": prefs.Minutes, "rules": prefs.Rules, "pools": prefs.Groups, "active": active, "checked": checked, "status": state, "nodes": nodes, "groups": groups, "live": live, "connections": num, "total": count.Load(), "up": up.Load(), "down": down.Load(), "heap": stats.HeapAlloc, "uptime": int(time.Since(boot).Seconds()), "busy": probing, "history": history, "rollback": hasPrev, "online": engine != nil && last != "", "dns": len(info.DNS.Rules), "routes": len(info.Route.Rules), "sets": info.Route.RuleSet})
}
func ui(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == "GET" && r.URL.Path == "/app.js" {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Write([]byte(js))
		return
	}
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method == "GET" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(strings.Replace(html, "__CSRF__", csrf, 1)))
		return
	}
	var q struct {
		Filter                                                FilterConfig
		ID, Label, CSRF, Action, Mode, URL, Raw, Name, Member string
		Minutes                                               int
		Source                                                Source
		Rules                                                 []Policy
		Groups                                                []Pool
	}
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 700<<10)).Decode(&q) != nil || q.CSRF != csrf {
		http.Error(w, "denied", 403)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	var err error
	switch q.Action {
	case "filterStatus", "filterReset":
		json.NewEncoder(w).Encode(filterStatus(q.Action == "filterReset"))
		return
	case "filterApply", "filterRefresh":
		err = beginFilter(q.Filter, q.Action == "filterRefresh", false)
	case "filterTest":
		d := cleanName(q.Name)
		if d == "" {
			err = invalid
			break
		}
		why, hit := current.Load().lookup(d)
		json.NewEncoder(w).Encode(obj{"reason": why, "hit": hit, "host": hostProbe(d)})
		return
	case "status":
		snapshot(w)
		return
	case "probe":
		if !measure(q.Name) {
			err = invalid
		}
	case "select":
		mu.Lock()
		err = invalid
		if engine != nil {
			o, _ := engine.Outbound().Outbound(q.Name)
			if g, ok := o.(*group.Selector); ok && g.SelectOutbound(q.Member) {
				choices[q.Name] = q.Member
				err = put(filepath.Join(data, "choices.json"), choices)
			}
		}
		mu.Unlock()
	case "sync", "edit", "rollback", "import", "addFeed", "editFeed", "removeFeed", "refreshFeed", "switchFeed":
		if strings.HasSuffix(q.Action, "Feed") {
			q.Raw = q.ID
		}
		p := Settings{Label: strings.TrimSpace(q.Label), Mode: q.Mode, Minutes: q.Minutes, Rules: q.Rules, Groups: q.Groups}
		if p.Mode == "gist" {
			p.Source = q.Source
		}
		if p.Mode == "url" {
			p.URL = q.URL
		}
		err = update(p, []byte(q.Raw), q.Action)
	default:
		err = invalid
	}
	if err != nil {
		msg := "操作失败，请检查配置或等待当前任务结束"
		if _, ok := err.(*os.PathError); !ok {
			msg = err.Error()
		}
		json.NewEncoder(w).Encode(obj{"error": msg})
		return
	}
	w.Write([]byte("{}"))
}
