package main

import (
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

const maxClients14 = 4096

type client14 struct {
	Window
	active int
	until  time.Time
}
type event14 struct {
	Time   time.Time
	Reason string
}
type traffic14 struct {
	recent                                     [16]event14
	cursor                                     int
	remoteLimited, remoteErrors                uint64
	clients                                    map[netip.Addr]*client14
	sweep                                      time.Time
	accepted, limited, invalid, isolated, peak uint64
	edge                                       string
	quota                                      *quota14
}

func (g *Guard) configure14() error {
	if file := os.Getenv("MSL14_EDGE_TOKEN_FILE"); file != "" {
		b, e := os.ReadFile(file)
		if e != nil {
			return e
		}
		g.traffic.edge = strings.TrimSpace(string(b))
		if len(g.traffic.edge) < 32 {
			return denied
		}
	}
	return nil
}

// Trust proxy metadata only on the loopback connection authenticated by the operator.
func (t *traffic14) source(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	ip, e := netip.ParseAddr(host)
	if e != nil {
		return netip.Addr{}, false
	}
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() && r.Header.Get("X-MSL-Edge") != "" {
		if t.edge == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-MSL-Edge")), []byte(t.edge)) != 1 {
			return netip.Addr{}, false
		}
		ip, e = netip.ParseAddr(r.Header.Get("X-MSL-Client"))
		if e != nil || ip.Zone() != "" {
			return netip.Addr{}, false
		}
		ip = ip.Unmap()
	}
	return ip, true
}
func (g *Guard) clientAdmission(ip netip.Addr, cost int, now time.Time) (*client14, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	t := &g.traffic
	if t.clients == nil {
		t.clients = make(map[netip.Addr]*client14)
	}
	if !now.Before(t.sweep) {
		for key, b := range t.clients {
			if b.active == 0 && !now.Before(b.until) && now.Sub(b.Since) >= 30*time.Second {
				delete(t.clients, key)
			}
		}
		t.sweep = now.Add(5 * time.Second)
	}
	c := t.clients[ip]
	if c == nil && len(t.clients) < maxClients14 {
		c = &client14{}
		t.clients[ip] = c
	}
	reason := "client table full"
	retry := 1
	if c != nil {
		if now.Sub(c.Since) >= 10*time.Second {
			c.Window = Window{Since: now}
		}
		c.Requests++
		c.Cost += cost
		prev := c.Score
		c.Score = risk(c.Requests, c.Invalid, c.Cost)
		if prev < 66 && c.Score >= 66 {
			g.alerts++
		}
		if c.Invalid >= 12 && c.Score >= 66 && !now.Before(c.until) {
			c.until = now.Add(20 * time.Second)
			t.isolated++
		}
		// Keep capacity for low-cost reads while the expensive routes are saturated.
		limit := 32
		if cost >= 5 {
			limit = 24
		}
		switch {
		case now.Before(c.until):
			reason = "client cooldown"
			retry = int((c.until.Sub(now) + time.Second - 1) / time.Second)
		case c.Requests > 360 || c.Invalid >= 30 || c.Cost > workBudget(c.Score, 0, g.inflight):
			reason = "work budget"
			retry = max(1, int((c.Since.Add(10*time.Second).Sub(now)+time.Second-1)/time.Second))
		case g.inflight < limit && c.active < 8:
			c.active++
			g.inflight++
			t.accepted++
			t.peak = max(t.peak, uint64(g.inflight))
			return c, 0
		default:
			reason = "concurrency limit"
		}
	}
	t.recent[t.cursor] = event14{now.UTC(), reason}
	t.cursor = (t.cursor + 1) % len(t.recent)
	t.limited++
	g.limited++
	return nil, retry
}
func (g *Guard) finish14(c *client14, bad bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.inflight--
	c.active--
	if bad {
		c.Invalid++
		g.traffic.invalid++
	}
}
