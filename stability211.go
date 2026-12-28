package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The new dotted namespace was invalid in v15. Its high water mark keeps
// archived IDs unavailable without ever consulting a local history index.
func (b *Book15) sequence211(a Action15, h int64) bool {
	x := a.Terms
	suffix, seq := strings.CutPrefix(x.ID, "s21.")
	if !seq {
		return x.CloseAt == 0
	}
	if !isOrder211(a.Kind) {
		return false
	}
	if a.Kind != "create" {
		return true
	}
	n, e := strconv.ParseUint(suffix, 10, 64)
	if e != nil || n > maxNonce || n != b.Sequence[x.Merchant]+1 || x.CloseAt < max(x.Expiry, x.HoldUntil)+64 || x.CloseAt <= h || x.CloseAt-h > 1000000 {
		return false
	}
	b.Sequence = maps.Clone(b.Sequence)
	if b.Sequence == nil {
		b.Sequence = map[string]uint64{}
	}
	b.Sequence[x.Merchant] = n
	return true
}
func isOrder211(kind string) bool {
	switch kind {
	case "create", "pay", "charge", "release", "refund", "expire":
		return true
	}
	return false
}
func eventKey211(m string, n uint64) string { return fmt.Sprintf("pay/event/%s/%020d", m, n) }
func (s *Snapshot5) event211(o Order15, writes map[string][]byte) {
	if o.Status != "settled" && o.Status != "refunded" && o.Status != "cancelled" {
		return
	}
	m := o.Terms.Merchant
	b := s.Pay
	b.Events = maps.Clone(b.Events)
	if b.Events == nil {
		b.Events = map[string]uint64{}
	}
	b.Events[m]++
	writes[eventKey211(m, b.Events[m])] = enc(o)
}

// Called once at finalization. The sorted fold makes the archive commitment
// independent of Go map iteration. Only opted-in orders have a closing height.
func (s *Snapshot5) close211(h int64, writes map[string][]byte) {
	if s.Pay == nil || len(s.Pay.Sequence) == 0 {
		return
	}
	var due []string
	for k, o := range s.Pay.Orders {
		if o.Terms.CloseAt > 0 && o.Terms.CloseAt <= h {
			due = append(due, k)
		}
	}
	if len(due) == 0 {
		return
	}
	slices.Sort(due)
	b := *s.Pay
	b.Orders = maps.Clone(b.Orders)
	s.Pay = &b
	s.Ledger.Accounts = maps.Clone(s.Ledger.Accounts)
	s.Ledger.cache = nil
	for _, k := range due {
		o := b.Orders[k]
		x := o.Terms
		if o.Status == "open" || o.Status == "held" {
			if o.Status == "held" {
				s.credit8(x.Payer, x.Amount)
			}
			s.credit8(x.Merchant, o.Reserve)
			o.Reserve = 0
			o.Status = "cancelled"
			o.Height = h
			o.Receipt = hash([]any{"MSL21/timeout", s.Network, h, x})
			s.event211(o, writes)
		}
		b.Archive = hash([]any{"MSL21/archive", b.Archive, k, o})
		writes["pay/order/"+k] = enc(o)
		delete(b.Orders, k)
	}
}
func (a *App5) archived211(k string) (Order15, bool) {
	var o Order15
	if a.rocks == nil {
		return o, false
	}
	raw, e := a.rocks.get("pay/order/" + k)
	ok := e == nil && json.Unmarshal(raw, &o) == nil && o.Terms.Merchant+"/"+o.Terms.ID == k
	return o, ok
}

// Only local Comet RPC is consulted. Never resubmit an ambiguous broadcast.
func (a *App5) ready211(ctx context.Context) bool {
	if a.restricted14() {
		return false
	}
	if a.rocks == nil {
		return true
	}
	a.mu.RLock()
	last, height, net := a.lastBlock211, a.state.Height, a.state.Network
	a.mu.RUnlock()
	if last.IsZero() || time.Since(last) > 20*time.Second || net != network15 {
		return false
	}
	req, e := http.NewRequestWithContext(ctx, "GET", a.rpc+"/status", nil)
	if e != nil {
		return false
	}
	client := http.Client{Timeout: 600 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return denied }}
	res, e := client.Do(req)
	if e != nil {
		return false
	}
	defer res.Body.Close()
	var status struct {
		Result struct {
			Node struct{ Network string } `json:"node_info"`
			Sync struct {
				Catching *bool  `json:"catching_up"`
				Height   string `json:"latest_block_height"`
			} `json:"sync_info"`
		}
	}
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&status) != nil {
		return false
	}
	r := status.Result
	v, e := strconv.ParseInt(r.Sync.Height, 10, 64)
	return e == nil && r.Node.Network == "msl6-"+net[:32] && r.Sync.Catching != nil && !*r.Sync.Catching && v >= height-1 && v <= height+1
}
func (a *App5) wait211(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for {
		if a.ready211(ctx) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(250 * time.Millisecond):
		}
	}
}

type proof211 struct {
	Format  string `json:"format"`
	Payload []byte `json:"payload"`
}

func envelope211(r Record111) proof211 { return proof211{"msl-proof-21.1", enc(r)} }
func readProof211(path string, r *Record111) error {
	raw, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	var p proof211
	if json.Unmarshal(raw, &p) != nil {
		return denied
	}
	if p.Format != "" || p.Payload != nil {
		if p.Format != "msl-proof-21.1" {
			return denied
		}
		raw = p.Payload
	}
	return json.Unmarshal(raw, r)
}

// One cursor per merchant and destination, stored outside consensus.
// Crashing between acknowledgement and fsync may replay the same receipt.
type cursor211 struct {
	Ack      uint64
	Attempts int
	Next     int64
}

func (a *App5) step211(merchant, path string, now time.Time, send func(Order15) error) error {
	var c cursor211
	if e := read(path, &c); e != nil && !os.IsNotExist(e) {
		return e
	}
	if now.Unix() < c.Next {
		return nil
	}
	s := a.view11()
	if s.Pay == nil || s.Network != network15 || s.Pay.Events[merchant] <= c.Ack || a.restricted14() {
		return nil
	}
	data, e := a.rocks.get(eventKey211(merchant, c.Ack+1))
	if e != nil {
		return e
	}
	var o Order15
	if json.Unmarshal(data, &o) != nil || o.Terms.Merchant != merchant || o.Receipt == "" || o.Height > s.Height {
		return denied
	}
	if send(o) == nil {
		c = cursor211{Ack: c.Ack + 1}
	} else {
		c.Attempts = min(c.Attempts+1, 10)
		c.Next = now.Unix() + int64(min(300, 1<<c.Attempts))
	}
	return replaceSync(path, c)
}
func (a *App5) startHooks211() func() {
	m, dest := os.Getenv("MSL16_MERCHANT"), os.Getenv("MSL21_HOOK")
	if os.Getenv("MSL21_AUTO") != "yes" || m == "" || dest == "" || a.view11().Network != network15 {
		return func() {}
	}
	path := filepath.Join(filepath.Dir(a.file), "hooks-"+hash([]string{network15, m, dest})+".json")
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-tick.C:
				if e := a.step211(m, path, now, deliver21); e != nil {
					a.guard.log.record("Webhook cursor or history unavailable", -1)
					select {
					case <-stop:
						return
					case <-time.After(time.Minute):
					}
				}
			}
		}
	}()
	return func() { close(stop); <-done }
}
