// Dedicated loopback gateways. Run each role under a separate OS identity.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"msl.local/executor/internal/admission"
	"msl.local/executor/internal/guard"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

type config struct {
	Role, Listen, Network, Pin string
	Origins                    []string
	GuardDir                   string
}
type peer struct {
	origin string
	ready  atomic.Bool
}
type pool struct {
	config
	peers                 []*peer
	seq, requests, failed atomic.Uint64
	http                  *http.Client
	slots                 chan struct{}
}

var digest = regexp.MustCompile("^[a-f0-9]{64}$")
var address = regexp.MustCompile("^(p5|q1|q2)[a-zA-Z0-9_-]{43}$")

func local(host string) bool { return net.ParseIP(host).IsLoopback() }
func setup(c config) (*pool, error) {
	bad := fmt.Errorf("invalid gateway configuration")
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil || !local(host) || !digest.MatchString(c.Network) || !digest.MatchString(c.Pin) || len(c.Origins) < 2 || len(c.Origins) > 16 {
		return nil, bad
	}
	if c.GuardDir != "" && (c.Role != "submit" || !filepath.IsAbs(c.GuardDir)) {
		return nil, bad
	}
	switch c.Role {
	case "scan", "proof", "submit":
	default:
		return nil, bad
	}
	p := &pool{config: c, slots: make(chan struct{}, 64), http: &http.Client{
		Transport:     &http.Transport{MaxConnsPerHost: 32, MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 6 * time.Second, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	seen := map[string]bool{}
	for _, s := range c.Origins {
		u, e := url.Parse(s)
		if e != nil || u.Hostname() == "" || u.User != nil || s != u.Scheme+"://"+u.Host || seen[s] || u.Host == c.Listen || !(u.Scheme == "https" || u.Scheme == "http" && local(u.Hostname())) {
			return nil, bad
		}
		seen[s] = true
		p.peers = append(p.peers, &peer{origin: s})
	}
	return p, nil
}
func (p *pool) probe(b *peer) bool {
	path := "/v11/network"
	if p.Role == "scan" {
		path = "/v1/status"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, _ := http.NewRequestWithContext(ctx, "GET", b.origin+path, nil)
	res, e := p.http.Do(r)
	if e != nil {
		return false
	}
	defer res.Body.Close()
	var x struct {
		Network, Pin, Status string
		Active               struct{ NetworkID, Pin string }
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&x) != nil {
		return false
	}
	if p.Role == "scan" {
		return x.Network == p.Network && x.Pin == p.Pin && (x.Status == "synced" || x.Status == "archive" || x.Status == "stale" || x.Status == "disputed")
	}
	return x.Active.NetworkID == p.Network && ((p.Role != "proof" && p.GuardDir == "") || x.Active.Pin == p.Pin)
}
func (p *pool) watch(b *peer) {
	for {
		b.ready.Store(p.probe(b))
		time.Sleep(5 * time.Second)
	}
}
func (p *pool) allowed(r *http.Request) bool {
	if r.URL.IsAbs() || r.URL.RawPath != "" || len(r.RequestURI) > 512 || strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.Path, "//") {
		return false
	}
	switch p.Role {
	case "scan":
		return r.Method == "GET" && r.ContentLength == 0 && (strings.HasPrefix(r.URL.Path, "/v1/") || r.URL.Path == "/" || r.URL.Path == "/scan.css" || r.URL.Path == "/scan.js")
	case "proof":
		return r.Method == "GET" && r.ContentLength == 0 && r.URL.Path == "/v6/proof" && address.MatchString(r.URL.Query().Get("id")) && r.URL.RawQuery == "id="+r.URL.Query().Get("id")
	case "submit":
		return r.Method == "POST" && r.URL.Path == "/v5/submit" && r.URL.RawQuery == "" && r.Header.Get("Content-Type") == "application/json"
	}
	return false
}
func (p *pool) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" && r.URL.Path == "/metrics" {
		n := 0
		for _, b := range p.peers {
			if b.ready.Load() {
				n++
			}
		}
		if p.Role == "submit" && p.GuardDir != "" {
			open := 0
			if p.permit46() {
				open = 1
			}
			fmt.Fprintf(w, "msl_submit_guard_open %d\n", open)
		}
		fmt.Fprintf(w, "msl_ready_backends %d\nmsl_requests_total %d\nmsl_upstream_errors_total %d\n", n, p.requests.Load(), p.failed.Load())
		return
	}
	if !p.allowed(r) {
		http.NotFound(w, r)
		return
	}
	if p.Role == "submit" && !p.permit46() {
		w.Header().Set("Retry-After", "10")
		http.Error(w, "Payments paused. Check network status.", 503)
		return
	}
	p.requests.Add(1)
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		w.WriteHeader(429)
		return
	}
	var body []byte
	if p.Role == "submit" {
		var e error
		body, e = io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
		if e != nil {
			w.WriteHeader(413)
			return
		}
		var envelope struct {
			Transfer struct{ Signature string }
			VM       *struct{ Raw string }
		}
		if json.Unmarshal(body, &envelope) != nil || envelope.Transfer.Signature == "" && !(p.GuardDir != "" && envelope.VM != nil && envelope.VM.Raw != "") {
			w.WriteHeader(400)
			return
		}
	}
	stream := r.URL.Path == "/v1/events"
	timeout := 15 * time.Second
	if stream {
		timeout = 6 * time.Minute
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	start := int((p.seq.Add(1) - 1) % uint64(len(p.peers)))
	for n := 0; n < len(p.peers); n++ {
		b := p.peers[(start+n)%len(p.peers)]
		if !b.ready.Load() {
			continue
		}
		req, e := http.NewRequestWithContext(ctx, r.Method, b.origin+r.URL.RequestURI(), bytes.NewReader(body))
		if e != nil {
			w.WriteHeader(400)
			return
		}
		if p.Role == "submit" {
			req.Header.Set("Content-Type", "application/json")
		}
		if stream && len(r.Header.Get("Last-Event-ID")) <= 96 {
			req.Header.Set("Last-Event-ID", r.Header.Get("Last-Event-ID"))
		}
		res, e := p.http.Do(req)
		if e != nil || res.StatusCode >= 500 || res.StatusCode/100 == 3 {
			if res != nil {
				res.Body.Close()
			}
			if ctx.Err() != nil {
				break
			}
			p.failed.Add(1)
			b.ready.Store(false)
			if p.Role == "submit" {
				break
			}
			continue
		}
		defer res.Body.Close()
		for _, k := range []string{"Content-Type", "Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Cache-Control", "Retry-After"} {
			if v := res.Header.Get(k); v != "" {
				w.Header().Set(k, v)
			}
		}
		if p.Role != "scan" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
		}
		if stream {
			w.Header().Set("X-Accel-Buffering", "no")
		}
		w.WriteHeader(res.StatusCode)
		if stream {
			buf := make([]byte, 4096)
			for {
				n, e := res.Body.Read(buf)
				if n > 0 {
					if _, err := w.Write(buf[:n]); err != nil {
						return
					}
					if http.NewResponseController(w).Flush() != nil {
						return
					}
				}
				if e != nil {
					return
				}
			}
		}
		if _, err := io.Copy(w, res.Body); err != nil {
			panic(http.ErrAbortHandler)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(503)
	if p.Role == "submit" {
		fmt.Fprint(w, `{"error":"Submission unconfirmed. Check signed history before retrying."}`)
	} else {
		fmt.Fprint(w, `{"error":"No available replica"}`)
	}
}
func main() {
	if len(os.Args) != 2 {
		log.Fatal("edge41 ROLE.json")
	}
	f, e := os.Open(os.Args[1])
	if e != nil {
		log.Fatal(e)
	}
	var c config
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		log.Fatal(e)
	}
	f.Close()
	p, e := setup(c)
	if e != nil {
		log.Fatal(e)
	}
	for _, b := range p.peers {
		go p.watch(b)
	}
	// Long-lived explorer streams may not consume the ordinary request budget.
	h := admission.Wrap(p, admission.Limits{Concurrent: 56, Burst: 128, PerSecond: 160}, "/v1/events", admission.Limits{Concurrent: 8, Burst: 8, PerSecond: 4})
	s := http.Server{Addr: c.Listen, Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 370 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 8192}
	log.Fatal(admission.ListenAndServe(&s, 128))
}

func (p *pool) permit46() bool {
	if p.GuardDir == "" {
		return true
	}
	if _, e := os.Lstat(filepath.Join(p.GuardDir, "PAUSE")); !os.IsNotExist(e) {
		return false
	}
	f, e := os.Open(filepath.Join(p.GuardDir, "lease.json"))
	if e != nil {
		return false
	}
	defer f.Close()
	data, e := io.ReadAll(io.LimitReader(f, 4097))
	var l guard.Lease
	return e == nil && len(data) <= 4096 && json.Unmarshal(data, &l) == nil && l.Current(p.Network, p.Pin)
}
