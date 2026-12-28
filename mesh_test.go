package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// A test-only TCP bridge. Cutting it closes the existing connections too.
type bridge struct {
	mu     sync.Mutex
	up     bool
	active map[net.Conn]bool
	addr   string
}

func (b *bridge) set(on bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.up = on
	if !on {
		for c := range b.active {
			c.Close()
		}
	}
}
func proxy(t *testing.T, target string) *bridge {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	b := &bridge{active: map[net.Conn]bool{}, addr: l.Addr().String(), up: true}
	t.Cleanup(func() { l.Close(); b.set(false) })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				b.mu.Lock()
				if !b.up {
					b.mu.Unlock()
					return
				}
				b.active[c] = true
				b.mu.Unlock()
				defer func() { b.mu.Lock(); delete(b.active, c); b.mu.Unlock() }()
				remote, e := net.Dial("tcp", target)
				if e != nil {
					return
				}
				defer remote.Close()
				go io.Copy(c, remote)
				io.Copy(remote, c)
			}()
		}
	}()
	return b
}
func TestContacts(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	n := &Node{id: 1, net: "test", G: Genesis{Transport: [][]byte{pub}}}
	m := &Mesh{n: n}
	a := Announcement{"test", 0, "127.0.0.1:34000", time.Now().Unix() + 60, nil}
	a.Signature = ed25519.Sign(key, a.message())
	if m.learn(a) {
		t.Fatal("private endpoint")
	}
	m.cfg.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	if !m.learn(a) || m.learn(a) {
		t.Fatal("announcement replay")
	}
	a.Until++
	if m.learn(a) {
		t.Fatal("forged contact")
	}
	a.Network = "other"
	a.Signature = ed25519.Sign(key, a.message())
	if m.learn(a) {
		t.Fatal("cross-network contact")
	}
}
func TestMesh(t *testing.T) {
	if _, e := os.Stat("./msl"); e != nil {
		t.Skip("make test builds the binary")
	}
	root := t.TempDir()
	src := filepath.Join(root, "origin")
	for i := range 6 {
		t.Setenv(fmt.Sprintf("MSL_REMOTE_%d", i), "")
	}
	t.Setenv("MSL_HSM_INDEX", "")
	base := 13000 + int(random(1)[0])*40
	pass := b64(random(24))
	setup(src, pass, base)
	passFile := filepath.Join(root, "pass")
	if e := os.WriteFile(passFile, []byte(pass), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("MSL_PASS_FILE", passFile)
	addr := func(i int) string { return fmt.Sprintf("127.0.0.1:%d", base+i) }
	gate := proxy(t, addr(0))
	last := proxy(t, addr(0))
	backup := proxy(t, addr(3))
	for i := range 6 {
		cfg := MeshConfig{Seeds: map[int]string{}, Relay: i == 0 || i == 3}
		if i < 3 {
			cfg.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
		}
		if i == 0 || i == 1 || i == 3 {
			cfg.Listen = addr(i)
		}
		if i == 1 {
			cfg.Advertise = addr(i)
		}
		if i == 1 || i == 2 {
			cfg.Seeds[0] = addr(0)
		}
		if i >= 3 {
			cfg.Seeds[0] = gate.addr
		}
		if i > 3 {
			cfg.Seeds[3] = addr(3)
		}
		if i == 5 {
			cfg.Seeds[0] = last.addr
			cfg.Seeds[3] = backup.addr
		}
		d := filepath.Join(root, name(i))
		if e := bundle(src, i, d, cfg); e != nil {
			t.Fatal(e)
		}
		files, _ := os.ReadDir(d)
		if len(files) != 2 {
			t.Fatal("unexpected secrets in bundle")
		}
		c := exec.Command("./msl", "node", d, fmt.Sprint(i))
		c.Stderr = os.Stderr
		if e := c.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	}
	client := http.Client{Timeout: time.Second}
	get := func(i int, route string, v any) bool {
		res, e := client.Get("http://" + addr(i+1000) + route)
		if e != nil {
			return false
		}
		defer res.Body.Close()
		return res.StatusCode == 200 && json.NewDecoder(res.Body).Decode(v) == nil
	}
	type status struct {
		Network struct {
			Direct                                      []int
			RelayedStreams, Reconnections, SyncedBlocks int
		}
	}
	wait := func(label string, ok func() bool) {
		for range 145 {
			if ok() {
				return
			}
			time.Sleep(150 * time.Millisecond)
		}
		for i := range 6 {
			var r status
			get(i, "/consensus", &r)
			var s State
			get(i, "/status", &s)
			t.Log(i, r, s.Height)
		}
		t.Fatal(label)
	}
	wait("automatic discovery", func() bool {
		var a, b status
		return get(0, "/consensus", &a) && len(a.Network.Direct) == 5 && get(2, "/consensus", &b) && slices.Contains(b.Network.Direct, 1)
	})
	send := func(i int) {
		c := exec.Command("./msl", "send", src, fmt.Sprint(i), "1", "2", "15000")
		if b, e := c.CombinedOutput(); e != nil {
			t.Fatal(e, string(b))
		}
	}
	atHeight := func(count, h int) bool {
		tip := ""
		for i := range count {
			var s State
			if !get(i, "/status", &s) || s.Height != h || tip != "" && s.Tip != tip {
				return false
			}
			tip = s.Tip
		}
		return true
	}
	gate.set(false)
	last.set(false)
	wait("3+3 split", func() bool { var a status; return get(0, "/consensus", &a) && len(a.Network.Direct) == 2 })
	send(2)
	time.Sleep(2200 * time.Millisecond)
	if !atHeight(6, 0) {
		t.Fatal("partition finalized")
	}
	gate.set(true)
	last.set(true)
	wait("heal and finalize", func() bool { return atHeight(6, 1) })
	var zero status
	get(0, "/consensus", &zero)
	if zero.Network.RelayedStreams == 0 || zero.Network.Reconnections < 3 {
		t.Fatal("no relayed streams or reconnects", zero)
	}
	t.Log("discovered peer 1, healed 3+3; relay streams and reconnects", zero.Network)
	last.set(false)
	backup.set(false)
	wait("node 5 isolated", func() bool { var r status; return get(5, "/consensus", &r) && len(r.Network.Direct) == 0 })
	for h := 2; h <= 3; h++ {
		send(1)
		wait("five peers must advance", func() bool { return atHeight(5, h) })
	}
	var lag State
	if !get(5, "/status", &lag) || lag.Height != 1 {
		t.Fatal("isolation failed")
	}
	backup.set(true)
	last.set(true)
	wait("verified catch-up", func() bool { return atHeight(6, 3) })
	var end status
	if !get(5, "/consensus", &end) || end.Network.SyncedBlocks < 2 {
		t.Fatal("missing replay")
	}
	t.Log("node 5 caught up from height 1 to 3")
}
