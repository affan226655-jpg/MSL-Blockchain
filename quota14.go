package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Optional shared admission service for private, mutually authenticated gateways.
// Only IP and work weight travel to this service. No ledger or wallet data.

type quota14 struct {
	client *http.Client
	origin string
}

func tls14(dir string, serverMode bool) (*tls.Config, error) {
	b, e := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, denied
	}
	load := func() (*tls.Certificate, error) {
		c, e := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
		return &c, e
	}
	if _, e = load(); e != nil {
		return nil, e
	}
	c := &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true}
	if serverMode {
		c.ClientCAs = pool
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return load() }
	} else {
		c.RootCAs = pool
		c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return load() }
	}
	return c, nil
}
func privateClient14(dir string, timeout time.Duration) (*http.Client, error) {
	c, e := tls14(dir, false)
	if e != nil {
		return nil, e
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: c, IdleConnTimeout: 15 * time.Second, MaxConnsPerHost: 32}, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return denied }}, nil
}
func (q *quota14) allow(ctx context.Context, ip netip.Addr, cost int) int {
	r, e := http.NewRequestWithContext(ctx, "POST", q.origin+"/budget", nil)
	if e != nil {
		return 503
	}
	r.Header.Set("X-MSL-Source", ip.String())
	r.Header.Set("X-MSL-Weight", strconv.Itoa(cost))
	res, e := q.client.Do(r)
	if e != nil {
		return 503
	}
	defer res.Body.Close()
	if res.StatusCode == 204 || res.StatusCode == 429 {
		return res.StatusCode
	}
	return 503
}
func budgetHandler14(g *Guard) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(403)
			return
		}
		ip, e := netip.ParseAddr(r.Header.Get("X-MSL-Source"))
		cost, err := strconv.Atoi(r.Header.Get("X-MSL-Weight"))
		if r.URL.Path != "/budget" || r.Method != "POST" || r.ContentLength != 0 || e != nil || ip.Zone() != "" || err != nil || cost < 5 || cost > 20 {
			w.WriteHeader(400)
			return
		}
		c, _ := g.clientAdmission(ip.Unmap(), cost, time.Now())
		if c == nil {
			w.WriteHeader(429)
			return
		}
		g.finish14(c, false)
		w.WriteHeader(204)
	})
}
func budgetCLI14(dir string) {
	if len(os.Args) != 4 {
		panic("budget14 TLS_DIR PRIVATE_IP:PORT")
	}
	addr, e := netip.ParseAddrPort(os.Args[3])
	must(e)
	if !addr.Addr().IsPrivate() && !addr.Addr().IsLoopback() {
		panic("private bind required")
	}
	s := server(addr.String(), budgetHandler14(new(Guard)))
	s.TLSConfig, e = tls14(dir, true)
	must(e)
	must(listen(s))
}
func (a *App5) configure14(dir string) error {
	if e := a.guard.configure14(); e != nil {
		return e
	}
	if e := a.quarantine.open14(dir); e != nil {
		return e
	}
	if origin := os.Getenv("MSL14_BUDGET"); origin != "" {
		creds := os.Getenv("MSL14_BUDGET_TLS")
		if creds == "" || !strings.HasPrefix(origin, "https://") || !validOrigin12(origin) {
			return denied
		}
		c, e := privateClient14(creds, time.Second)
		if e != nil {
			return e
		}
		a.guard.traffic.quota = &quota14{c, origin}
	}
	if creds := os.Getenv("MSL14_PEER_TLS"); creds != "" {
		c, e := privateClient14(creds, 3*time.Second)
		if e != nil {
			return e
		}
		a.peerClient14 = c
	}
	return nil
}
