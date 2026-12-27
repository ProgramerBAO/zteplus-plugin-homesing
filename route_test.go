package main

import (
	"context"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"net"
	"net/http"
	"os"

	"testing"
	"time"
)

func resolver(t *testing.T, addr string) {
	c, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	upstream = c.LocalAddr().String()
	go func() {
		for {
			b := make([]byte, 4096)
			n, a, e := c.ReadFrom(b)
			if e != nil {
				return
			}
			go func() {
				d, e := net.DialTimeout("udp", addr, time.Second)
				if e != nil {
					return
				}
				defer d.Close()
				d.SetDeadline(time.Now().Add(3 * time.Second))
				d.Write(b[:n])
				m, e := d.Read(b)
				if e == nil {
					c.WriteTo(b[:m], a)
				}
			}()
		}
	}()
}
func testRedirect(t *testing.T) {
	// URLTest selects its initial winners asynchronously.
	before := current.Load()
	defer current.Store(before)
	current.Store(&filterState{Config: FilterConfig{Independent: true, Inspect: true}})
	time.Sleep(8 * time.Second)
	res := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return net.Dial(network, "127.0.0.1:1168")
	}}
	var prev string
	second := "cp.cloudflare.com"
	if os.Getenv("HS_ALT_204") == "1" {
		second = "www.google.com"
	}
	for _, host := range []string{"www.gstatic.com", second} {
		a, e := res.LookupIP(context.Background(), "ip4", host)
		if e != nil || len(a) != 1 || a[0].To4() == nil || a[0].To4()[0] != 198 || a[0].To4()[1] != 19 {
			t.Fatal("fake DNS")
		}
		ip := a[0].String()
		if prev == ip {
			t.Fatal("duplicate mapping")
		}
		prev = ip
		client := http.Client{Timeout: 17 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, n, addr string) (net.Conn, error) {
			c, s := net.Pipe()
			md := adapter.InboundContext{Inbound: "tcp-in", InboundType: "redirect", Source: M.ParseSocksaddr("192.0.2.10:43210"), Destination: M.ParseSocksaddr(ip + ":443")}
			go (inspectRouter{engine.Router()}).RouteConnectionEx(context.Background(), s, md, func(err error) { s.Close() })
			return c, nil
		}}}
		r, e := client.Get("https://" + host + "/generate_204")
		if e != nil {
			t.Fatalf("request failed %T, connections %d", e, count.Load())
		}
		r.Body.Close()
		t.Log(host, r.StatusCode)
		if r.StatusCode != 204 {
			t.Fatal("HTTPS status")
		}
	}
	if count.Load() < 2 || up.Load() == 0 || down.Load() == 0 {
		t.Fatal("missing traffic counters")
	}
}
