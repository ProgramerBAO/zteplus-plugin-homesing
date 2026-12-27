// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestChoiceIsolation(t *testing.T) {
	a := Settings{Mode: "url", URL: "https://a.invalid"}
	b := a
	b.URL = "https://b.invalid"
	if choicePath(a) == choicePath(b) {
		t.Fatal("shared choices")
	}
	b = a
	b.Minutes = 120
	b.Label = "new"
	if choicePath(a) != choicePath(b) {
		t.Fatal("lost choices")
	}
}
func TestInspectTimeout(t *testing.T) {
	prev := current.Load()
	defer current.Store(prev)
	current.Store(&filterState{})
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go a.Write([]byte("GET /"))
	filterStatus(true)
	r, h := inspectHost(context.Background(), b, 80)
	if h != "" || filterStatus(false)["diag"].(inspectionStats).Timeout != uint64(1) {
		t.Fatal("missing timeout")
	}
	a.Close()
	r.SetReadDeadline(time.Now().Add(time.Second))
	x, _ := io.ReadAll(r)
	if string(x) != "GET /" {
		t.Fatal("lost partial data")
	}
}
