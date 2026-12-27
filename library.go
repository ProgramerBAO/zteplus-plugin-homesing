// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type Feed struct {
	Label, Mode, URL string
	Source           Source
	Minutes          int
	Floor            int64
}

func (p Settings) feed() Feed { return Feed{p.Label, p.Mode, p.URL, p.Source, p.Minutes, p.Floor} }
func (f Feed) id() string {
	return digest([]byte(csrf + "\x00" + f.Mode + "\x00" + f.URL + "\x00" + f.Source.Root + "\x00" + f.Source.Key))[:24]
}

// Stable across restarts. Unlike the UI id this never leaves the router.
func (f Feed) scope() string {
	return digest([]byte(f.Mode + "\x00" + f.URL + "\x00" + f.Source.Root + "\x00" + f.Source.Key))
}
func (f Feed) remote() bool { return f.Mode == "gist" || f.Mode == "url" }
func (f Feed) name() string {
	if f.Label != "" {
		return f.Label
	}
	if f.Mode == "gist" {
		return "签名 Gist"
	}
	return "在线订阅"
}
func (f Feed) valid() bool {
	return f.remote() && len(f.Label) <= 96 && !strings.ContainsAny(f.Label, "\r\n") && !strings.Contains(f.Label, "://") && f.Minutes >= 15 && f.Minutes <= 1440 && (f.Mode == "url" || validateSource(f.Source))
}

type feedCheck struct {
	At, OK, Stamp int64
	Quota         string
}

var checks = map[string]feedCheck{}

func library(p Settings) []obj {
	items := []obj{}
	all := append([]Feed{p.feed()}, p.Others...)
	for i, f := range all {
		if !f.remote() {
			continue
		}
		v := checks[f.id()]
		ts := v.OK
		if i == 0 {
			ts = checked
		}
		next := ts + int64(f.Minutes)*60
		if v.At > v.OK {
			next = max(next, v.At+300)
		}
		items = append(items, obj{"next": next, "id": f.id(), "name": f.name(), "mode": f.Mode, "minutes": f.Minutes, "active": i == 0, "checked": ts, "failed": v.At > v.OK})
	}
	return items
}

// Only mutate copies. The active slot commits the base and its catalog together.
func carry(p, prior Settings, stamp int64) (Settings, error) {
	p.Rules, p.Groups = prior.Rules, prior.Groups
	f := p.feed()
	if f.remote() && !f.valid() {
		return p, invalid
	}
	old := prior.feed()
	if old.Mode == "gist" {
		old.Floor = max(old.Floor, stamp)
	}
	p.Others = nil
	for _, v := range append([]Feed{old}, prior.Others...) {
		if !v.remote() {
			continue
		}
		if v.id() == f.id() {
			p.Floor = max(p.Floor, v.Floor)
			if p.Label == "" {
				p.Label = v.Label
			}
			continue
		}
		p.Others = append(p.Others, v)
	}
	if len(p.Others) > 7 {
		return p, errors.New("备用订阅最多 7 个，请先移除一个")
	}
	return p, nil
}
func saveBook(p Settings) error {
	mu.Lock()
	defer mu.Unlock()
	if last == "" || put(filepath.Join(last, "settings.json"), p) != nil {
		return errors.New("无法保存订阅库")
	}
	prefs = p
	return nil
}
func cacheDir(f Feed) string { return filepath.Join(run, "feed-"+f.id()) }

// Only operation's owner writes caches. No untrusted path components.
func refreshFeed(f Feed) (err error) {
	if !f.valid() {
		return invalid
	}
	id := f.id()
	mu.RLock()
	v := checks[id]
	mu.RUnlock()
	now := time.Now().Unix()
	previous := v
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			v = previous
		}
		v.At = now
		if err == nil {
			v.OK = now
		}
		checks[id] = v
	}()
	var st syscall.Statfs_t
	if syscall.Statfs(run, &st) != nil || uint64(st.Bavail)*uint64(st.Bsize) < 8<<20 {
		return errors.New("运行空间不足，保留上次缓存")
	}
	dir := cacheDir(f)
	temp := filepath.Join(run, "feed-pending")
	if os.RemoveAll(temp) != nil || os.Mkdir(temp, 0700) != nil {
		return invalid
	}
	defer os.RemoveAll(temp)
	if f.Mode == "gist" {
		m, e := f.Source.stage(temp, true, 0, dir)
		if e != nil || m.Time < max(f.Floor, v.Stamp) {
			return errors.New("备用签名源校验失败")
		}
		v.Stamp = m.Time
	} else {
		raw, q, e := subscription(f.URL)
		if e != nil {
			return e
		}
		b, e := localProfile(raw)
		if e != nil {
			return e
		}
		if os.WriteFile(filepath.Join(temp, "HomeSing.json"), b, 0600) != nil {
			return invalid
		}
		v.Quota = q
		v.Stamp = now
	}
	b, e := create(temp, Settings{}, nil)
	if e != nil {
		return errors.New("备用配置预检失败")
	}
	b.Close()
	backup := dir + ".old"
	if os.RemoveAll(backup) != nil {
		return invalid
	}
	if e := os.Rename(dir, backup); e != nil && !os.IsNotExist(e) {
		return invalid
	}
	if os.Rename(temp, dir) != nil {
		_ = os.Rename(backup, dir)
		return invalid
	}
	_ = os.RemoveAll(backup)
	return nil
}
func manage(p Settings, cmd, id string, label string, minutes int, in Feed) error {
	p.Others = append([]Feed(nil), p.Others...)
	if cmd == "addFeed" {
		if last == "" || !in.valid() || len(p.Others) >= 7 {
			return errors.New("请先应用主配置，备用订阅最多 7 个")
		}
		for _, v := range append([]Feed{p.feed()}, p.Others...) {
			if v.id() == in.id() {
				return errors.New("此来源已存在")
			}
		}
		if e := refreshFeed(in); e != nil {
			mu.Lock()
			delete(checks, in.id())
			mu.Unlock()
			return e
		}
		p.Others = append(p.Others, in)
		return saveBook(p)
	}
	if cmd == "editFeed" && p.feed().id() == id {
		p.Label, p.Minutes = label, minutes
		if !p.feed().valid() {
			return invalid
		}
		return saveBook(p)
	}
	for i, f := range p.Others {
		if f.id() != id {
			continue
		}
		switch cmd {
		case "editFeed":
			f.Label, f.Minutes = label, minutes
			if !f.valid() {
				return invalid
			}
			p.Others[i] = f
			return saveBook(p)
		case "removeFeed":
			p.Others = append(p.Others[:i], p.Others[i+1:]...)
			if e := saveBook(p); e != nil {
				return e
			}
			mu.Lock()
			delete(checks, id)
			mu.Unlock()
			target := Settings{Mode: f.Mode, URL: f.URL, Source: f.Source}
			if err := os.Remove(guardFile(target)); err != nil && !os.IsNotExist(err) {
				return err
			}
			if err := os.Remove(choicePath(target)); err != nil && !os.IsNotExist(err) {
				return err
			}
			return os.RemoveAll(cacheDir(f))
		case "refreshFeed":
			return refreshFeed(f)
		}
	}
	return invalid
}
func dueFeed(now int64) string {
	for _, f := range prefs.Others {
		v := checks[f.id()]
		if now >= v.At+300 && now >= v.OK+int64(60*f.Minutes) {
			return f.id()
		}
	}
	return ""
}
func switchFeed(p Settings, id string) (Settings, string, error) {
	for _, f := range p.Others {
		if f.id() != id {
			continue
		}
		mu.RLock()
		v := checks[id]
		mu.RUnlock()
		if v.OK == 0 || time.Now().Unix()-v.OK >= int64(f.Minutes*60) {
			if e := refreshFeed(f); e != nil {
				return Settings{}, "", e
			}
			mu.RLock()
			v = checks[id]
			mu.RUnlock()
		}
		return Settings{Mode: f.Mode, URL: f.URL, Source: f.Source, Minutes: f.Minutes, Label: f.Label, Quota: v.Quota, Floor: v.Stamp}, cacheDir(f), nil
	}
	return Settings{}, "", invalid
}
