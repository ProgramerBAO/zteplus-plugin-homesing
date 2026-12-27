// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"github.com/sagernet/sing-box/protocol/group"
	"maps"
	"path/filepath"
	"slices"
	"time"
)

// All state is protected by mu. Never interpret an absent URLTest sample as a failure.
type quality struct {
	At, LastOK               int64
	Good, Bad, Delay, Jitter int
	Quarantined              bool
}

func (q quality) record(ms int, now int64) quality {
	if now-q.At > 1800 || now < q.At {
		q = quality{}
	}
	q.At = now
	if ms <= 0 {
		q.Good = 0
		q.Bad++
		if q.Bad >= 2 {
			q.Quarantined = true
		}
		return q
	}
	q.LastOK = now
	q.Bad = 0
	q.Good++
	if q.Good >= 2 {
		q.Quarantined = false
	}
	if q.Delay == 0 {
		q.Delay = ms
	} else {
		d := max(q.Delay-ms, ms-q.Delay)
		q.Jitter = (3*q.Jitter + d) / 4
		q.Delay = (3*q.Delay + ms) / 4
	}
	return q
}
func (q quality) state(now int64) string {
	switch {
	case q.At == 0:
		return "未探测"
	case now-q.At > 1800:
		return "样本过期"
	case q.Quarantined && q.Good > 0:
		return "恢复观察"
	case q.Quarantined:
		return "暂时隔离"
	case q.Bad > 0:
		return "单次失败"
	case q.Good < 2:
		return "初测通过"
	case q.Delay > 800 || q.Jitter > 250:
		return "高延迟或波动"
	default:
		return "健康"
	}
}
func (q quality) cost() int { return q.Delay + q.Jitter }
func pick(tags []string, cur string, samples map[string]quality, now, last int64) string {
	c := samples[cur]
	// Missing or stale evidence never triggers failover. Two failures bypass cooldown.
	if c.At == 0 || now-c.At > 1800 || now < c.At {
		return cur
	}
	if !c.Quarantined && (c.Good < 2 || now-last < 600) {
		return cur
	}
	best := cur
	for _, tag := range tags {
		q := samples[tag]
		if tag == cur || q.Good < 2 || q.Quarantined || now-q.At > 1800 || now < q.At {
			continue
		}
		if best == cur || q.cost() < samples[best].cost() {
			best = tag
		}
	}
	if !c.Quarantined && c.cost()-samples[best].cost() < max(100, c.cost()/5) {
		return cur
	}
	return best
}

var health = map[string]quality{}
var guards = map[string]string{}
var switched = map[string]int64{}

func guardFile(p Settings) string { return filepath.Join(data, "guard-"+p.feed().scope()+".json") }
func loadGuards(p Settings) {
	health = map[string]quality{}
	switched = map[string]int64{}
	guards = map[string]string{}
	if load(guardFile(p), &guards) != nil || guards == nil {
		guards = map[string]string{}
	}
}
func candidates(g *group.Selector) []string {
	var tags []string
	for _, t := range g.All() {
		o, ok := engine.Outbound().Outbound(t)
		if !ok {
			continue
		}
		switch o.Type() {
		case "vless", "trojan", "hysteria2", "shadowsocks":
			tags = append(tags, t)
		}
	}
	return tags
}
func setGuard(name string, enable bool) error {
	if engine == nil {
		return invalid
	}
	o, _ := engine.Outbound().Outbound(name)
	g, ok := o.(*group.Selector)
	if !ok {
		return invalid
	}
	next := maps.Clone(guards)
	if enable {
		tags := candidates(g)
		if len(tags) < 2 || g.Selected("tcp") == nil {
			return invalid
		}
		if _, ok := next[name]; ok {
			return nil
		}
		next[name] = g.Selected("tcp").Tag()
	} else {
		delete(next, name)
	}
	if err := put(guardFile(prefs), next); err != nil {
		return err
	}
	guards = next
	delete(switched, name)
	return nil
}
func guardedGroups(fn func(string, *group.Selector, []string)) {
	if engine == nil {
		return
	}
	for name := range guards {
		o, _ := engine.Outbound().Outbound(name)
		g, ok := o.(*group.Selector)
		if !ok || g.Selected("tcp") == nil {
			continue
		}
		tags := candidates(g)
		if len(tags) >= 2 {
			fn(name, g, tags)
		}
	}
}
func rebalance(now int64) {
	guardedGroups(func(name string, g *group.Selector, tags []string) {
		cur := g.Selected("tcp").Tag()
		next := pick(tags, cur, health, now, switched[name])
		// Mixed selectors: only explicitly enabled groups may leave a nested selection.
		// Wait for two different qualified leaves. Never choose DIRECT as fallback.
		if !slices.Contains(tags, cur) {
			best := ""
			ready := 0
			for _, t := range tags {
				q := health[t]
				if q.Good < 2 || q.Quarantined || now < q.At || now-q.At > 1800 {
					continue
				}
				ready++
				if best == "" || q.cost() < health[best].cost() {
					best = t
				}
			}
			if ready < 2 {
				return
			}
			next = best
		}
		if cur != next && g.SelectOutbound(next) {
			switched[name] = now
			why := "延迟改善"
			if !slices.Contains(tags, cur) {
				why = "首次优选"
			}
			if health[cur].Quarantined {
				why = "故障恢复"
			}
			note("智能优选 · " + name + " · " + why + " · " + cur + " → " + next)
		}
	})
}

// One node per tick globally, regardless of how many groups share it.
func dueProbe(now int64) string {
	best := ""
	guardedGroups(func(_ string, _ *group.Selector, tags []string) {
		for _, tag := range tags {
			at := health[tag].At
			if (now-at >= 300 || now < at) && (best == "" || at < health[best].At) {
				best = tag
			}
		}
	})
	return best
}
func watchGroups() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		measure("", true)
	}
}
