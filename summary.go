// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/sagernet/sing-box/common/urltest"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

var activeHistory *urltest.HistoryStorage

// Reuse the core's existing history. The summary contains only counters,
// a node-order fingerprint and timings. Do not send node or domain names.
func observe(now time.Time) obj {
	mu.RLock()
	defer mu.RUnlock()
	var names []string
	if engine != nil {
		for _, o := range engine.Outbound().Outbounds() {
			switch o.Type() {
			case "direct", "selector", "urltest":
				continue
			}
			names = append(names, o.Tag())
		}
	}
	sort.Strings(names)
	n := 0
	flows.Range(func(_, _ any) bool { n++; return true })
	filterStats.Lock()
	blocked := filterStats.blocked
	filterStats.Unlock()
	mode := "native"
	if f := current.Load(); f != nil && f.Config.Independent {
		mode = "independent"
	}
	metrics := map[string]string{"download_bytes": fmt.Sprint(down.Load()), "upload_bytes": fmt.Sprint(up.Load())}
	const per = 48
	offset := int(now.Unix()/60%int64(max(1, (len(names)+per-1)/per))) * per
	for j := offset; j < min(len(names), offset+per); j += 12 {
		var samples []string
		for _, name := range names[j:min(j+12, len(names))] {
			v := "-"
			if activeHistory != nil {
				if h := activeHistory.LoadURLTestHistory(name); h != nil && now.Sub(h.Time) >= 0 && now.Sub(h.Time) < 25*time.Minute && h.Delay > 0 && h.Delay <= 9999 {
					v = strconv.Itoa(int(h.Delay))
				}
			}
			samples = append(samples, v)
		}
		metrics[fmt.Sprintf("ms_%03d", j)] = strings.Join(samples, ",")
	}
	text := fmt.Sprintf("HomeSing | TCP %d | total %d | DNS %s | blocked %d | nodes %d | order %s | checked %d", n, count.Load(), mode, blocked, len(names), digest([]byte(strings.Join(names, "\n")))[:12], checked)
	return obj{"text": text, "metrics": metrics}
}
func report() {
	base, token := os.Getenv("RPKG_HOST_API"), os.Getenv("RPKG_HOST_TOKEN")
	u, e := url.Parse(base)
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || token == "" {
		return
	}
	c := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: client.CheckRedirect}
	for {
		b, _ := json.Marshal(observe(time.Now()))
		req, err := http.NewRequest("POST", base+"/v1/summary", bytes.NewReader(b))
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		if resp, err := c.Do(req); err == nil {
			resp.Body.Close()
		}
		time.Sleep(15 * time.Second)
	}
}
