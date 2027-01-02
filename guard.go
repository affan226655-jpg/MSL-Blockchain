package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

type Window struct {
	Since                          time.Time
	Requests, Invalid, Cost, Score int
}

// Public requests use per-source traffic14 state. Fixed slots are reserved for authenticated legacy peers.
type Guard struct {
	traffic                   traffic14
	log                       AuditLog
	hold                      [7]time.Time
	epoch                     time.Time
	flows                     map[string]map[string]bool
	mu                        sync.Mutex
	windows                   [7]Window
	inflight, limited, alerts int
}

func (g *Guard) stats() any {
	g.mu.Lock()
	defer g.mu.Unlock()
	return map[string]any{"windows": g.windows, "limited": g.limited, "alerts": g.alerts}
}
func (g *Guard) admit(id, weight int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := &g.windows[id]
	if time.Since(a.Since) >= 10*time.Second {
		*a = Window{Since: time.Now()}
	}
	a.Requests++
	a.Cost += weight
	prev := a.Score
	a.Score = risk(a.Requests, a.Invalid, a.Cost)
	if a.Score >= 66 && prev < 66 {
		g.alerts++
	}
	g.inspect(id, a)
	cooling := 0
	for _, until := range g.hold[:6] {
		if time.Now().Before(until) {
			cooling++
		}
	}
	if time.Now().Before(g.hold[id]) || g.inflight >= 32 || a.Requests > 360 || a.Cost > workBudget(a.Score, cooling, g.inflight) || a.Invalid >= 30 {
		g.limited++
		return false
	}
	g.inflight++
	return true
}

type watched struct {
	http.ResponseWriter
	bad bool
}

func (w *watched) WriteHeader(code int) {
	w.bad = w.bad || (code >= 400 && code < 500 && code != 409 && code != 429)
	w.ResponseWriter.WriteHeader(code)
}
func (g *Guard) wrap(h http.Handler, keys [][]byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := 6
		if keys != nil {
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
				w.WriteHeader(403)
				return
			}
			pub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
			id = -1
			for i, k := range keys {
				if ok && bytes.Equal(k, pub) {
					id = i
					break
				}
			}
			if id < 0 || id >= 6 {
				w.WriteHeader(403)
				return
			}
		}
		weight := 1
		switch r.URL.Path {
		case "/v12/delta":
			weight = 20
		case "/v23/proof", "/v23/create", "/v23/order", "/v23/report", "/v23/dispute", "/v23/approve":
			weight = 10
		case "/v11/prepare", "/v11/prepare-full", "/round", "/sign":
			weight = 8
		case "/v5/submit", "/v6/proof", "/tx", "/submit", "/v1/simulate":
			weight = 5
		case "/":
			if r.Method == "POST" {
				weight = 15
			}
		}
		if keys == nil {
			ip, ok := g.traffic.source(r)
			if !ok {
				w.WriteHeader(403)
				return
			}
			client, retry := g.clientAdmission(ip, weight, time.Now())
			if client == nil {
				w.Header().Set("Retry-After", strconv.Itoa(retry))
				w.WriteHeader(429)
				return
			}
			out := &watched{ResponseWriter: w}
			defer func() { g.finish14(client, out.bad) }()
			if g.traffic.quota != nil && weight >= 5 {
				code := g.traffic.quota.allow(r.Context(), ip, weight)
				if code != 204 {
					g.mu.Lock()
					if code == 429 {
						g.traffic.remoteLimited++
					} else {
						g.traffic.remoteErrors++
					}
					g.mu.Unlock()
					w.Header().Set("Retry-After", "10")
					w.WriteHeader(code)
					return
				}
			}
			h.ServeHTTP(out, r)
			return
		}
		if !g.admit(id, weight) {
			w.Header().Set("Retry-After", "10")
			w.WriteHeader(429)
			return
		}
		out := &watched{ResponseWriter: w}
		defer func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.inflight--
			if out.bad {
				g.windows[id].Invalid++
			}
		}()
		h.ServeHTTP(out, r)
	})
}
func paused(dir string) bool {
	_, e := os.Stat(filepath.Join(dir, "SAFE"))
	return !os.IsNotExist(e)
}
func changeSafe(dir string, on bool) error {
	file := filepath.Join(dir, "SAFE")
	if on {
		if paused(dir) {
			return nil
		}
		return persist(file, time.Now().UTC())
	}
	e := os.Remove(file)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func safeCLI(dir string) {
	if len(os.Args) != 3 {
		panic("pause or resume requires a node, signer or network directory")
	}
	targets := []string{}
	for i := range 6 {
		for _, id := range []string{name(i), signerName(i)} {
			p := filepath.Join(dir, id)
			if info, e := os.Stat(p); e == nil && info.IsDir() {
				targets = append(targets, p)
			}
		}
	}
	if len(targets) == 0 {
		if _, e := os.Stat(filepath.Join(dir, "identity")); e != nil {
			if _, e = os.Stat(filepath.Join(dir, "signer.key")); e != nil {
				panic("not a node or signer folder")
			}
		}
		targets = append(targets, dir)
	}
	for _, p := range targets {
		if os.Args[1] == "resume" && protected(p) {
			panic("use two-admin unlock")
		}
		must(changeSafe(p, os.Args[1] == "pause"))
		fmt.Println(p, "safe mode", paused(p))
	}
}

// Bound accepted sockets before HTTP parsing and TLS handshakes.
type cappedListener struct {
	net.Listener
	slots chan struct{}
}
type countedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *countedConn) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }
func (l *cappedListener) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		select {
		case l.slots <- struct{}{}:
			return &countedConn{Conn: c, release: func() { <-l.slots }}, nil
		default:
			c.Close()
		}
	}
}
func listen(s *http.Server) error {
	tcp, e := net.Listen("tcp", s.Addr)
	if e != nil {
		return e
	}
	l := &cappedListener{tcp, make(chan struct{}, 96)}
	if s.TLSConfig != nil {
		return s.ServeTLS(l, "", "")
	}
	return s.Serve(l)
}
