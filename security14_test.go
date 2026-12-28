package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClientIsolation14(t *testing.T) {
	var g Guard
	h := g.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/invalid" {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(204)
	}), nil)
	request := func(addr, path string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = addr
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for range 35 {
		if request("192.0.2.1:1", "/invalid") == 429 {
			break
		}
	}
	if request("192.0.2.1:2", "/") != 429 || request("192.0.2.2:1", "/") != 204 || g.traffic.isolated != 1 {
		t.Fatal("client isolation failed", g.traffic)
	}
	c, _ := g.clientAdmission(netip.MustParseAddr("192.0.2.1"), 1, time.Now().Add(25*time.Second))
	if c == nil {
		t.Fatal("cooldown did not expire")
	}
	g.finish14(c, false)
}
func TestProxy14(t *testing.T) {
	cfg := traffic14{edge: strings.Repeat("z", 64)}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:22"
	r.Header.Set("X-MSL-Client", "192.0.2.7")
	r.Header.Set("X-Forwarded-For", "192.0.2.8")
	if ip, ok := cfg.source(r); !ok || !ip.IsLoopback() {
		t.Fatal("unauthenticated proxy metadata")
	}
	r.Header.Set("X-MSL-Edge", "wrong")
	if _, ok := cfg.source(r); ok {
		t.Fatal("bad proxy token")
	}
	r.Header.Set("X-MSL-Edge", cfg.edge)
	if ip, ok := cfg.source(r); !ok || ip.String() != "192.0.2.7" {
		t.Fatal("edge mapping")
	}
}
func TestCapacity14(t *testing.T) {
	var g Guard
	now := time.Now()
	var open []*client14
	for n := range 32 {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(1 + n/8)})
		cost := 8
		if n >= 24 {
			cost = 1
		}
		if n == 8 {
			if c, _ := g.clientAdmission(netip.MustParseAddr("192.0.2.1"), 1, now); c != nil {
				t.Fatal("per client cap")
			}
		}
		if n == 24 {
			if c, _ := g.clientAdmission(ip, 8, now); c != nil {
				t.Fatal("read reserve")
			}
		}
		c, _ := g.clientAdmission(ip, cost, now)
		if c == nil {
			t.Fatal(n)
		}
		open = append(open, c)
	}
	if c, _ := g.clientAdmission(netip.MustParseAddr("192.0.2.9"), 1, now); c != nil {
		t.Fatal("total cap")
	}
	for _, c := range open {
		g.finish14(c, false)
	}
	if g.inflight != 0 {
		t.Fatal("slot leak")
	}
}
func TestMonitor14(t *testing.T) {
	d := t.TempDir()
	a := App5{file: filepath.Join(d, "state9.rocks")}
	var r Record111
	must(read("evidence/block140.json", &r))
	a.state = r.State
	check := func(method, path, addr string) int {
		r := httptest.NewRequest(method, "http://127.0.0.1:24003"+path, nil)
		r.RemoteAddr = addr
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w.Code
	}
	if check("GET", "/v14/security", "192.0.2.1:2") != 403 || check("GET", "/v14/security", "127.0.0.1:3") != 200 {
		t.Fatal("dashboard scope")
	}
	must(os.WriteFile(filepath.Join(d, "READ_ONLY14"), nil, 0600))
	if check("POST", "/v5/submit", "127.0.0.1:3") != 503 || check("GET", "/v11/network", "127.0.0.1:3") != 200 {
		t.Fatal("read-only switch")
	}
}
func TestHoldRestart14(t *testing.T) {
	d := t.TempDir()
	var q, r quarantine12
	must(q.open14(d))
	q.blocked("https://peer.invalid", true)
	must(r.open14(d))
	if !r.blocked("https://peer.invalid", false) {
		t.Fatal("lost peer hold")
	}
}
func TestBudgetTLS14(t *testing.T) {
	d := t.TempDir()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	must(e)
	put := func(name, kind string, b []byte) {
		must(os.WriteFile(filepath.Join(d, name), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}), 0600))
	}
	put("ca.pem", "CERTIFICATE", der)
	issue := func(serial int64) {
		p, k, e := ed25519.GenerateKey(rand.Reader)
		must(e)
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
		b, e := x509.CreateCertificate(rand.Reader, cert, ca, p, key)
		must(e)
		put("tls.crt", "CERTIFICATE", b)
		raw, e := x509.MarshalPKCS8PrivateKey(k)
		must(e)
		put("tls.key", "PRIVATE KEY", raw)
	}
	issue(2)
	var g Guard
	s := httptest.NewUnstartedServer(budgetHandler14(&g))
	s.TLS, e = tls14(d, true)
	must(e)
	leaf, e := s.TLS.GetCertificate(nil)
	must(e)
	s.TLS.Certificates = []tls.Certificate{*leaf}
	s.StartTLS()
	defer s.Close()
	ip := netip.MustParseAddr("192.0.2.11")
	var gateways []*quota14
	for range 2 {
		c, e := privateClient14(d, time.Second)
		must(e)
		defer c.CloseIdleConnections()
		gateways = append(gateways, &quota14{c, s.URL})
	}
	ask := func(i int) int { return gateways[i].allow(context.Background(), ip, 20) }
	if ask(0) != 204 {
		t.Fatal("valid client denied")
	}
	issue(3)
	if ask(1) != 204 {
		t.Fatal("rotated pair rejected")
	}
	for range 46 {
		if ask(0) == 429 {
			break
		}
	}
	if ask(1) != 429 {
		t.Fatal("second gateway ignored aggregate budget")
	}
	anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: s.TLS.ClientCAs}}, Timeout: time.Second}
	if (&quota14{anonymous, s.URL}).allow(context.Background(), ip, 20) != 503 {
		t.Fatal("missing certificate accepted")
	}
}

func TestClientBound14(t *testing.T) {
	g := new(Guard)
	now := time.Now()
	g.traffic.clients = make(map[netip.Addr]*client14)
	for i := range maxClients14 {
		ip := netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)})
		g.traffic.clients[ip] = &client14{Window: Window{Since: now}}
	}
	ip := netip.MustParseAddr("192.0.2.9")
	if c, _ := g.clientAdmission(ip, 1, now); c != nil {
		t.Fatal("unbounded client table")
	}
	if c, _ := g.clientAdmission(ip, 1, now.Add(time.Minute)); c == nil {
		t.Fatal("expired clients not reclaimed")
	}
}
