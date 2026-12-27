// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sagernet/sing-box/protocol/group"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"
)

var prefs Settings
var operation sync.Mutex
var checked int64
var history []string
var choices = map[string]string{}

func note(s string) {
	state = s
	history = append([]string{time.Now().UTC().Format("15:04:05") + "  " + s}, history...)
	if len(history) > 24 {
		history = history[:24]
	}
}
func put(f string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if e = os.WriteFile(f+".tmp", b, 0600); e != nil {
		return e
	}
	return os.Rename(f+".tmp", f)
}
func load(f string, v any) error {
	b, e := os.ReadFile(f)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}
func choicePath(p Settings) string { return filepath.Join(data, "choices-"+p.feed().scope()+".json") }
func restoreChoices(p Settings) {
	choices = map[string]string{}
	if load(choicePath(p), &choices) != nil || choices == nil {
		choices = map[string]string{}
	}
	for k, v := range choices {
		o, _ := engine.Outbound().Outbound(k)
		if g, ok := o.(*group.Selector); ok {
			g.SelectOutbound(v)
		}
	}
}
func other() string {
	if last == filepath.Join(data, "a") {
		return filepath.Join(data, "b")
	}
	return filepath.Join(data, "a")
}
func slot(dir string) (Settings, int64, error) {
	var p Settings
	if load(filepath.Join(dir, "settings.json"), &p) != nil {
		return p, 0, invalid
	}
	if p.Mode == "gist" {
		m, e := p.Source.stage(dir, false, 0, "")
		return p, m.Time, e
	}
	if p.Mode != "url" && p.Mode != "local" {
		return p, 0, invalid
	}
	fi, e := os.Stat(filepath.Join(dir, "HomeSing.json"))
	if e != nil {
		return p, 0, e
	}
	return p, fi.ModTime().Unix(), nil
}
func activate(dir string, p Settings, stamp int64) error {
	// Called under the engine lock. Do not overwrite the live slot.
	if engine != nil {
		engine.Close()
		engine = nil
	}
	recoverOld := func() {
		if engine != nil {
			engine.Close()
			engine = nil
		}
		if last == "" {
			if bootstrap() != nil {
				os.Exit(2)
			}
		} else if start(last, prefs) != nil {
			note("回退异常，请检查插件状态")
		}
	}
	if start(dir, p) != nil {
		recoverOld()
		return errors.New("核心启动失败，未切换配置")
	}
	if e := put(filepath.Join(data, "active.json"), filepath.Base(dir)); e != nil {
		recoverOld()
		return errors.New("无法保存版本指针")
	}
	prefs = p
	last = dir
	active = stamp
	results = map[string]int{}
	note("配置已应用")
	return nil
}
func update(p Settings, raw []byte, action string) (err error) {
	if !operation.TryLock() {
		return errors.New("已有任务进行中")
	}
	defer operation.Unlock()
	defer func() {
		if err != nil {
			mu.Lock()
			note(err.Error())
			mu.Unlock()
		}
	}()
	mu.Lock()
	dir := other()
	old := last
	prior := prefs
	floor := active
	mu.Unlock()
	var cached string
	switch action {
	case "addFeed", "editFeed", "removeFeed", "refreshFeed":
		return manage(prior, action, string(raw), p.Label, p.Minutes, p.feed())
	case "switchFeed":
		p, cached, err = switchFeed(prior, string(raw))
		if err != nil {
			return err
		}
	}
	if action == "rollback" {
		v, t, e := slot(dir)
		if e != nil {
			return errors.New("没有可用的历史版本")
		}
		mu.Lock()
		defer mu.Unlock()
		// Roll back the base and overlay together, but never resurrect removed backup feeds.
		if v.feed().id() != prior.feed().id() && v.feed().remote() {
			found := false
			for _, f := range prior.Others {
				if f.id() == v.feed().id() {
					found = true
					v.Label = f.Label
					v.Minutes = f.Minutes
				}
			}
			if !found {
				return errors.New("历史来源已移除，请重新导入")
			}
		} else if v.feed().remote() {
			v.Label = prior.Label
			v.Minutes = prior.Minutes
		}
		book, e := carry(v, prior, active)
		if e != nil {
			return e
		}
		v.Others = book.Others
		v.Floor = book.Floor
		if put(filepath.Join(dir, "settings.json"), v) != nil {
			return invalid
		}
		if e := activate(dir, v, t); e != nil {
			return e
		}
		checked = 0
		return nil
	}
	if action == "sync" {
		if prior.Mode != "gist" && prior.Mode != "url" {
			return invalid
		}
		p = prior
		defer func() {
			mu.Lock()
			defer mu.Unlock()
			id := prior.feed().id()
			if err != nil {
				checks[id] = feedCheck{At: time.Now().Unix()}
			} else {
				delete(checks, id)
			}
		}()
	}
	if action == "edit" {
		if len(p.Groups) > 16 || len(p.Rules) > 256 {
			return invalid
		}
		prior.Groups = p.Groups
		prior.Rules = p.Rules
		p = prior
	}
	if p.Minutes < 15 || p.Minutes > 1440 {
		return invalid
	}
	if action == "import" || action == "switchFeed" {
		p, err = carry(p, prior, floor)
		if err != nil {
			return err
		}
	}
	payload, _ := json.Marshal(p)
	if len(payload) > 144<<10 {
		return invalid
	}
	temp := filepath.Join(data, "pending")
	if os.RemoveAll(temp) != nil || os.Mkdir(temp, 0700) != nil {
		return errors.New("暂存目录不可写")
	}
	defer os.RemoveAll(temp)
	now := time.Now().Unix()
	stamp := now
	if action == "edit" || cached != "" {
		if cached != "" {
			old = cached
		}
		if old == "" {
			return invalid
		}
		entries, _ := os.ReadDir(old)
		for _, x := range entries {
			if x.Name() == "HomeSing.json" || x.Name() == "HomeSing.sig" || strings.HasSuffix(x.Name(), ".srs") {
				b, e := os.ReadFile(filepath.Join(old, x.Name()))
				if e != nil || os.WriteFile(filepath.Join(temp, x.Name()), b, 0600) != nil {
					return errors.New("复制失败")
				}
			}
		}
		stamp = floor
		if cached != "" {
			stamp = p.Floor
			if p.Mode == "gist" {
				m, e := p.Source.stage(temp, false, 0, "")
				if e != nil || m.Time != stamp {
					return invalid
				}
			}
		}
	} else if p.Mode == "gist" {
		if !validateSource(p.Source) {
			return errors.New("请检查 Gist 目录和签名公钥")
		}
		if old == "" && action == "import" {
			// Adopt the previous installation only after verification with the supplied key.
			cur, _ := os.ReadFile(filepath.Join(data, "current"))
			slots := []string{"a", "b"}
			if string(cur) == "b" {
				slots = []string{"b", "a"}
			}
			for _, slotName := range slots {
				d := filepath.Join(data, slotName)
				m, e := p.Source.stage(d, false, 0, "")
				if e != nil || m.Time > now+600 || now-m.Time > 7*86400 {
					continue
				}
				if put(filepath.Join(d, "settings.json"), p) != nil {
					return invalid
				}
				mu.Lock()
				defer mu.Unlock()
				return activate(d, p, m.Time)
			}
		}
		if prior.Source != p.Source || prior.Mode != "gist" {
			floor = 0
		}
		m, e := p.Source.stage(temp, true, floor, old)
		if e != nil {
			return errors.New("签名、时间或下载校验失败")
		}
		if m.Time < p.Floor {
			return errors.New("签名版本早于历史版本")
		}
		if m.Time == floor {
			mu.Lock()
			defer mu.Unlock()
			checked = now
			if p.Minutes != prefs.Minutes || p.Label != prefs.Label {
				q := prefs
				q.Minutes = p.Minutes
				q.Label = p.Label
				if put(filepath.Join(old, "settings.json"), q) != nil {
					return invalid
				}
				prefs = q
			}
			note("已同步 · 无变化")
			return nil
		}
		if action == "sync" && prior.Mode == "gist" && prior.Source == p.Source && old != "" {
			raw, _ := os.ReadFile(filepath.Join(old, "HomeSing.sig"))
			prev, ve := p.Source.verify(raw)
			if ve == nil && len(prev.Files) == len(m.Files) {
				same := true
				for file, h := range m.Files {
					if prev.Files[file] != h {
						same = false
						break
					}
				}
				if same {
					if _, e := p.Source.stage(old, false, 0, ""); e == nil {
						blob, e := os.ReadFile(filepath.Join(temp, "HomeSing.sig"))
						target := filepath.Join(old, "HomeSing.sig")
						if e != nil || os.WriteFile(target+".tmp", blob, 0600) != nil || os.Rename(target+".tmp", target) != nil {
							return invalid
						}
						mu.Lock()
						active = m.Time
						checked = now
						note("已更新签名 · 配置未变化")
						mu.Unlock()
						return nil
					}
				}
			}
		}
		stamp = m.Time
	} else {
		if p.Mode == "url" {
			var e error
			raw, p.Quota, e = subscription(p.URL)
			if e != nil {
				return e
			}
		} else if p.Mode != "local" {
			return invalid
		}
		b, e := localProfile(raw)
		if e != nil {
			return e
		}
		if action == "sync" {
			prev, _ := os.ReadFile(filepath.Join(old, "HomeSing.json"))
			if digest(prev) == digest(b) {
				mu.Lock()
				defer mu.Unlock()
				checked = now
				if p.Quota != prefs.Quota {
					if put(filepath.Join(old, "settings.json"), p) != nil {
						return invalid
					}
					prefs = p
				}
				note("已同步 · 无变化")
				return nil
			}
		}
		if os.WriteFile(filepath.Join(temp, "HomeSing.json"), b, 0600) != nil {
			return invalid
		}
	}
	if put(filepath.Join(temp, "settings.json"), p) != nil {
		return errors.New("设置写入失败")
	}
	test, e := create(temp, p, nil)
	if e != nil {
		return errors.New("配置预检失败，请检查分组与规则")
	}
	test.Close()
	mu.Lock()
	defer mu.Unlock()
	// Keep the previous rollback slot until both start and pointer commit succeed.
	backup := dir + ".previous"
	if err := os.RemoveAll(backup); err != nil {
		return invalid
	}
	moved := os.Rename(dir, backup)
	if moved != nil && !os.IsNotExist(moved) {
		return invalid
	}
	if os.Rename(temp, dir) != nil {
		if moved == nil && os.Rename(backup, dir) != nil {
			return errors.New("历史槽恢复失败")
		}
		return errors.New("无法提交配置")
	}
	if e := activate(dir, p, stamp); e != nil {
		if os.Rename(dir, temp) != nil || (moved == nil && os.Rename(backup, dir) != nil) {
			return errors.New("应用失败，历史槽恢复异常")
		}
		return e
	}
	_ = os.RemoveAll(backup)
	if action != "edit" {
		checked = now
		if cached != "" {
			checked = checks[p.feed().id()].OK
		}
		delete(checks, p.feed().id())
		_ = os.RemoveAll(cacheDir(p.feed()))
	}
	return nil
}
func bootstrap() error {
	dir := filepath.Join(run, "setup")
	if os.MkdirAll(dir, 0700) != nil {
		return invalid
	}
	cfg := obj{"log": obj{"disabled": true}, "dns": obj{"servers": []any{obj{"type": "udp", "tag": "host"}}, "rules": []any{}, "final": "host"},
		"inbounds":  []any{obj{"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 1168}, obj{"type": "redirect", "tag": "tcp-in", "listen": "0.0.0.0", "listen_port": 17968}},
		"outbounds": []any{obj{"type": "direct", "tag": "DIRECT"}}, "route": obj{"rule_set": []any{}, "rules": []any{obj{"inbound": "dns-in", "action": "hijack-dns"}, obj{"inbound": "tcp-in", "action": "reject"}}, "final": "DIRECT"}}
	if put(filepath.Join(dir, "HomeSing.json"), cfg) != nil {
		return invalid
	}
	return start(dir, Settings{})
}
func main() {
	runtime.GOMAXPROCS(1)
	debug.SetMemoryLimit(48 << 20)
	debug.SetGCPercent(55)
	data = os.Getenv("RPKG_DATA_DIR")
	run = os.Getenv("RPKG_RUNTIME_DIR")
	upstream = os.Getenv("RPKG_UPSTREAM_DNS")
	port := os.Getenv("RPKG_ADMIN_PORT")
	if data == "" || run == "" || upstream == "" || port == "" {
		os.Exit(1)
	}
	// Session keys change at restart. Remove only our ephemeral backup cache.
	entries, _ := os.ReadDir(run)
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "feed-") && (len(e.Name()) == 29 || e.Name() == "feed-pending" || strings.HasSuffix(e.Name(), ".old")) {
			_ = os.RemoveAll(filepath.Join(run, e.Name()))
		}
	}
	initFilter()

	var cur string
	load(filepath.Join(data, "active.json"), &cur)
	paths := []string{"a", "b"}
	if cur == "b" {
		paths = []string{"b", "a"}
	}
	for _, n := range paths {
		dir := filepath.Join(data, n)
		// A crash before the pointer commit must not promote an uncommitted candidate.
		if cur != "" && n != cur {
			if _, e := os.Stat(dir + ".previous"); e == nil {
				if os.RemoveAll(dir) != nil || os.Rename(dir+".previous", dir) != nil {
					continue
				}
			}
		}
		p, t, e := slot(dir)
		// Migrate the legacy global choices only for the configured boot slot.
		if e == nil && n == cur {
			legacy := filepath.Join(data, "choices.json")
			if _, err := os.Stat(choicePath(p)); os.IsNotExist(err) {
				_ = os.Rename(legacy, choicePath(p))
			}
		}
		if e == nil && start(dir, p) == nil {
			prefs = p
			last = dir
			active = t
			note("已载入缓存")
			break
		}
	}
	if engine == nil && bootstrap() != nil {
		fmt.Println("setup failed")
		os.Exit(2)
	}
	go report()
	go watchGroups()
	server := http.Server{Addr: "127.0.0.1:" + port, Handler: http.HandlerFunc(ui), ReadTimeout: 12 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 16384}
	go func() {
		if server.ListenAndServe() != nil {
			os.Exit(2)
		}
	}()
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		var retry int64
		for range ticker.C {
			mu.RLock()
			now := time.Now().Unix()
			due := (prefs.Mode == "gist" || prefs.Mode == "url") && now >= retry && now-checked >= int64(60*prefs.Minutes)
			next := dueFeed(now)
			mu.RUnlock()
			if !due && next != "" {
				_ = update(Settings{}, []byte(next), "refreshFeed")
			}
			if due {
				if update(Settings{}, nil, "sync") != nil {
					retry = now + 300
				} else {
					retry = 0
				}
			}
		}
	}()
	fmt.Println("HomeSing management ready")
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
	<-c
	mu.Lock()
	if engine != nil {
		engine.Close()
	}
	mu.Unlock()
}
