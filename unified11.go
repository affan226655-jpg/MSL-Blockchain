package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type Plan11 struct {
	Count, Revision, Idle, Load     int
	Recent                          [8]int
	Cross, Payments, Splits, Merges uint64
}
type Cert11 struct {
	Revision int
	Votes    []Ballot5
}

func lane11(id string, n int) int {
	pk, ok := public(id)
	if !ok {
		return -1
	}
	return shard(pk[0], n)
}
func (s Snapshot5) groups11() [][]string {
	p := s.Plan
	ids := make([]string, len(s.Members))
	for i, m := range s.Members {
		ids[i] = b64(m.Duty)
	}
	sort.Strings(ids)
	// Shift responsibility at each epoch and permute between rounds.
	seed := hash([]any{s.Network, p.Revision / p.Count})
	sort.Slice(ids, func(i, j int) bool { return hash([]string{seed, ids[i]}) < hash([]string{seed, ids[j]}) })
	groups := make([][]string, p.Count)
	for i, k := range ids {
		j := (i + p.Revision) % p.Count
		groups[j] = append(groups[j], k)
	}
	return groups
}
func (s *Snapshot5) advance11(prev Snapshot5, h int64) {
	if s.Plan == nil {
		return
	}
	p := *s.Plan

	n := 0
	for i := len(s.History) - 1; i >= 0 && s.History[i].Height == h; i-- {
		t := s.History[i]
		n++
		p.Payments++
		if lane11(t.From, p.Count) != lane11(t.To, p.Count) {
			p.Cross++
		}
	}
	if n > 0 {
		p.Idle = 0
	} else {
		p.Idle++
	}
	p.Load += n - p.Recent[h%8]
	p.Recent[h%8] = n
	old := p.Count
	if p.Load >= 2*old && old < 8 && len(s.Members) >= 4*old {
		p.Count *= 2
	}
	if p.Idle >= 12 && p.Count > 2 {
		p.Count /= 2
	}
	for p.Count > 2 && len(s.Members) < p.Count*2 {
		p.Count /= 2
	}
	if old < p.Count {
		p.Splits++
	} else if old > p.Count {
		p.Merges++
	}
	if old != p.Count {
		p.Idle = 0
		p.Load = 0
		p.Recent = [8]int{}
	}
	if old != p.Count || prev.Version != s.Version || h%64 == 0 {
		p.Revision++
	}
	s.Plan = &p
	s.Ledger.Shards = p.Count
	s.Ledger.Quiet = 0
}
func (s Snapshot5) message11(m Item5) []byte {
	m.Certificate = nil
	return enc([]any{"MSL11/prepare", s.Network, s.Version, s.Plan.Revision, s.Plan.Count, m})
}
func (s Snapshot5) check11(m Item5) bool {
	if s.Plan == nil || m.Transfer == nil {
		return m.Certificate == nil
	}
	c := m.Certificate
	if c == nil || c.Revision != s.Plan.Revision || len(c.Votes) > len(s.Members) || m.Pulse != nil || m.Budget != nil || m.Change != nil {
		return false
	}
	groups := s.groups11()
	msg := s.message11(m)
	seen := map[string]bool{}
	for _, v := range c.Votes {
		k := b64(v.Key)
		if seen[k] || len(v.Key) != 32 || !ed25519.Verify(v.Key, msg, v.Signature) {
			return false
		}
		seen[k] = true
	}
	for _, id := range []string{m.Transfer.From, m.Transfer.To} {
		i := lane11(id, len(groups))
		if i < 0 {
			return false
		}
		count := 0
		for _, k := range groups[i] {
			if seen[k] {
				count++
			}
		}
		if count < quor(len(groups[i])) {
			return false
		}
	}
	return true
}
func (a *App5) setup11(dir string) {
	if a.state.Plan == nil {
		return
	}
	if e := read(filepath.Join(dir, "duty11.key"), &a.duty); e != nil && !os.IsNotExist(e) {
		panic(e)
	}
	if a.duty != nil && len(a.duty) != 64 {
		panic("invalid shard key")
	}
	for _, origin := range strings.Split(os.Getenv("MSL11_PEERS"), ",") {
		if origin == "" {
			continue
		}
		u, e := url.Parse(origin)
		if e != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || len(a.peers11) >= 32 || !(u.Scheme == "https" || u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()) {
			panic("invalid shard endpoint")
		}
		a.peers11 = append(a.peers11, origin)
	}
}
func (a *App5) view11() Snapshot5 { a.mu.RLock(); defer a.mu.RUnlock(); return a.state }
func (a *App5) http11(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/v11/shards" && r.URL.Path != "/v11/prepare" {
		return false
	}
	s := a.view11()
	if s.Plan == nil {
		w.WriteHeader(404)
		return true
	}
	g := s.groups11()
	if r.Method == "GET" && r.URL.Path == "/v11/shards" {
		sums := make([]uint64, len(g))
		var total uint64
		for id, ac := range s.Ledger.Accounts {
			i := lane11(id, len(g))
			v, ok := money(ac.Balance)
			if !ok || i < 0 {
				w.WriteHeader(500)
				return true
			}
			sums[i] += v
			total += v
		}
		vals := make([]string, len(g))
		for i, v := range sums {
			vals[i] = fmt.Sprint(v)
		}
		liq, ok := s.audit8()
		w.Write(enc(map[string]any{"network": s.Network, "height": s.Height, "plan": s.Plan, "committees": g, "balances": vals, "liquid": fmt.Sprint(liq), "cap": fmt.Sprint(cap8), "verified": ok && liq == total}))
		return true
	}
	if r.Method != "POST" || r.URL.Path != "/v11/prepare" || r.Header.Get("Content-Type") != "application/json" || len(a.duty) != 64 {
		w.WriteHeader(403)
		return true
	}
	var m Item5
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256000)).Decode(&m) != nil || m.Certificate != nil || m.Transfer == nil || m.Pulse != nil || m.Budget != nil || m.Change != nil || m.Transfer.Nonce == nil {
		w.WriteHeader(400)
		return true
	}
	pub := a.duty[32:]
	eligible := false
	for _, id := range []string{m.Transfer.From, m.Transfer.To} {
		i := lane11(id, len(g))
		if i < 0 {
			w.WriteHeader(400)
			return true
		}
		for _, k := range g[i] {
			if k == b64(pub) {
				eligible = true
			}
		}
	}
	if !eligible {
		w.WriteHeader(403)
		return true
	}
	if _, _, e := s.applyBody11(m, s.Height+1); e != nil {
		w.WriteHeader(409)
		return true
	}
	w.Write(enc(Ballot5{pub, ed25519.Sign(a.duty, s.message11(m))}))
	return true
}
func (a *App5) collect11(raw []byte) ([]byte, error) {
	s := a.view11()
	if s.Plan == nil {
		return raw, nil
	}
	var m Item5
	if json.Unmarshal(raw, &m) != nil {
		return nil, denied
	}
	if m.Transfer == nil || m.Certificate != nil {
		return raw, nil
	}
	if m.Transfer.Nonce == nil {
		return nil, denied
	}
	client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return denied }}
	if a.peerClient14 != nil {
		client = a.peerClient14
	}
	peers, e := a.targets12(s, m)
	if e != nil {
		return nil, e
	}
	msg := s.message11(m)
	ch := make(chan Ballot5, len(peers))
	for _, peer := range peers {
		go func() {
			var vote Ballot5
			defer func() { ch <- vote }()
			resp, e := client.Post(peer.Origin+"/v11/prepare", "application/json", bytes.NewReader(raw))
			if e != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode == 200 {
				_ = json.NewDecoder(io.LimitReader(resp.Body, 1024)).Decode(&vote)
				if !a.checkPeer12(peer, msg, vote) {
					vote = Ballot5{}
				}
			}
		}()
	}
	seen := map[string]bool{}
	c := &Cert11{Revision: s.Plan.Revision}
	for range peers {
		v := <-ch
		if len(v.Key) == 32 && !seen[string(v.Key)] && ed25519.Verify(v.Key, msg, v.Signature) {
			seen[string(v.Key)] = true
			c.Votes = append(c.Votes, v)
		}
	}
	sort.Slice(c.Votes, func(i, j int) bool { return bytes.Compare(c.Votes[i].Key, c.Votes[j].Key) < 0 })
	m.Certificate = c
	if !s.check11(m) {
		return nil, denied
	}
	return enc(m), nil
}
