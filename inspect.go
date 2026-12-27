// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/redirect"
	N "github.com/sagernet/sing/common/network"
)

type hitEvent struct {
	At                       int64
	Peer, Host, Reason, Kind string
}
type inspectRouter struct{ adapter.Router }

func inspectedRedirect(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, o option.RedirectInboundOptions) (adapter.Inbound, error) {
	return redirect.NewRedirect(ctx, inspectRouter{r}, l, tag, o)
}

type replay struct {
	net.Conn
	prefix *bytes.Reader
}

func (c *replay) Read(b []byte) (int, error) {
	if c.prefix.Len() > 0 {
		return c.prefix.Read(b)
	}
	return c.Conn.Read(b)
}

// Sniffers may replace transport errors with parse errors. Record the raw read.
type watchedRead struct {
	io.Reader
	timedOut bool
}

func (r *watchedRead) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	var e net.Error
	if errors.As(err, &e) && e.Timeout() {
		r.timedOut = true
	}
	return n, err
}

type inspectionStats struct{ HTTP, TLS, Timeout, Unknown, Busy, OtherPort uint64 }

func missed(timeout bool) {
	filterStats.Lock()
	defer filterStats.Unlock()
	if timeout {
		filterStats.diag.Timeout++
	} else {
		filterStats.diag.Unknown++
	}
}

var readers = make(chan struct{}, 24)

// Inspect a bounded copy only. Never override the original fake-IP destination.
// Partial, unknown and slow handshakes must preserve every byte for sing-box.
func inspectHost(ctx context.Context, c net.Conn, port uint16) (net.Conn, string) {
	if c.SetReadDeadline(time.Now().Add(300*time.Millisecond)) != nil {
		missed(false)
		return c, ""
	}
	defer c.SetReadDeadline(time.Time{})
	var buf bytes.Buffer
	reader := &watchedRead{Reader: io.TeeReader(io.LimitReader(c, 16384), &buf)}
	var m adapter.InboundContext
	var err error
	if port == 443 {
		err = sniff.TLSClientHello(ctx, &m, reader)
	} else {
		err = sniff.HTTPHost(ctx, &m, reader)
	}
	if err != nil {
		m.Domain = ""
	}
	if buf.Len() > 0 {
		c = &replay{c, bytes.NewReader(buf.Bytes())}
	}
	host := cleanName(m.Domain)
	if host == "" {
		missed(reader.timedOut)
	}
	return c, host
}
func (r inspectRouter) RouteConnectionEx(ctx context.Context, c net.Conn, m adapter.InboundContext, done N.CloseHandlerFunc) {
	f := current.Load()
	port := m.Destination.Port
	if f == nil || !f.Config.Independent || !f.Config.Inspect {
		r.Router.RouteConnectionEx(ctx, c, m, done)
		return
	}
	if port != 443 && port != 80 {
		filterStats.Lock()
		filterStats.diag.OtherPort++
		filterStats.Unlock()
		r.Router.RouteConnectionEx(ctx, c, m, done)
		return
	}
	select {
	case readers <- struct{}{}:
	default:
		filterStats.Lock()
		filterStats.diag.Busy++
		filterStats.Unlock()
		r.Router.RouteConnectionEx(ctx, c, m, done)
		return
	}
	go func() {
		next, host := inspectHost(ctx, c, port)
		<-readers
		if host != "" {
			why, hit := current.Load().lookup(host)
			filterStats.Lock()
			filterStats.inspected++
			if port == 443 {
				filterStats.diag.TLS++
			} else {
				filterStats.diag.HTTP++
			}
			if hit {
				filterStats.denied++
				filterStats.blocked++
				kind := "HTTP"
				if port == 443 {
					kind = "TLS"
				}
				events := filterStats.events
				filterStats.events = append([]hitEvent{{time.Now().Unix(), m.Source.Addr.String(), host, why, kind}}, events[:min(31, len(events))]...)
				filterStats.recent[filterStats.pos] = host
				filterStats.pos = (filterStats.pos + 1) % len(filterStats.recent)
			}
			filterStats.Unlock()
			if hit {
				c.Close()
				if done != nil {
					done(errors.New("blocked by filter"))
				}
				return
			}
		}
		r.Router.RouteConnectionEx(ctx, next, m, done)
	}()
}
