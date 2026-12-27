// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"github.com/sagernet/sing-box/protocol/group"
	"testing"
	"time"
)

func exerciseMixed(t *testing.T, p Settings) {
	t.Helper()
	defer func() { health = map[string]quality{}; guards = map[string]string{} }()
	for _, o := range engine.Outbound().Outbounds() {
		g, ok := o.(*group.Selector)
		if !ok {
			continue
		}
		tags := candidates(g)
		if len(tags) < 3 || len(tags) == len(g.All()) {
			continue
		}
		name := g.Tag()
		now := time.Now().Unix()
		if dueProbe(now) != "" || setGuard(name, true) != nil {
			t.Fatal("opt in")
		}
		if dueProbe(now) == "" {
			t.Fatal("missing probe")
		}
		old := g.Selected("tcp").Tag()
		for i, tag := range tags {
			ms := 300 + i
			health[tag] = quality{}.record(ms, now-300).record(ms, now)
		}
		health[old] = quality{}.record(-1, now-300).record(-1, now)
		rebalance(now)
		if g.Selected("tcp").Tag() == old {
			t.Fatal("failed to select eligible proxy")
		}
		if setGuard(name, false) != nil || !g.SelectOutbound(old) {
			t.Fatal("restore")
		}
		if setGuard(name, true) != nil {
			t.Fatal("repeat enable")
		}
		loadGuards(Settings{Mode: "url", URL: "https://other.invalid"})
		if len(guards) != 0 {
			t.Fatal("scope leak")
		}
		loadGuards(p)
		if guards[name] != old {
			t.Fatal("persistence")
		}
		if setGuard(name, false) != nil {
			t.Fatal("disable")
		}
		return
	}
	t.Skip("no mixed selector")
}
func TestSmartSelection(t *testing.T) {
	now := int64(10000)
	good := func(ms int) quality { return quality{}.record(ms, now-300).record(ms, now) }
	q := good(600)
	samples := map[string]quality{"a": q, "b": good(300), "outside": good(5)}
	check := func(want string, last int64) {
		t.Helper()
		if got := pick([]string{"a", "b"}, "a", samples, now, last); got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	}
	check("b", 0)
	check("a", now-599)
	check("b", now-600)
	samples["b"] = good(510)
	check("a", 0)
	samples["a"] = q.record(-1, now)
	check("a", 0)
	samples["a"] = samples["a"].record(-1, now)
	check("b", now)
	samples["b"] = quality{}
	check("a", 0)
	samples["b"] = good(250).record(-1, now).record(-1, now).record(200, now)
	check("a", 0)
	samples["b"] = samples["b"].record(200, now)
	check("b", now)
	now += 1801
	check("a", 0)
}
