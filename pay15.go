package main

// #include <stdint.h>
// extern uint64_t msl_remainder15(uint64_t,uint64_t);
import "C"

import (
	"fmt"
	"maps"
	"msl.local/executor/light6"
	"regexp"
)

// Never activate on the retired v14 genesis.
const network15 = "3ce99676abf7e64307dfd414378bc669ed0e4161b44a0197b89404a7f57533d7"

var id15 = regexp.MustCompile(`^([a-zA-Z0-9_-]{8,64}|s21\.[1-9][0-9]{0,15})$`)

type Terms15 struct {
	CloseAt             int64 `json:",omitempty"`
	Merchant, Payer, ID string
	Amount              uint64
	Expiry, HoldUntil   int64
	Sponsor             bool
	Split               map[string]uint64
}
type Action15 struct {
	Kind     string
	Terms    Terms15
	Mandate  string
	Interval int64
	Count    uint64
	Votes    []Ballot5 `json:",omitempty"`
}
type Order15 struct {
	Terms             Terms15
	Status            string
	Reserve, Refunded uint64
	Height            int64
	Receipt           string
}
type Mandate15 struct {
	Terms          Terms15
	Next, Interval int64
	Left           uint64
}
type Book15 struct {
	Sequence  map[string]uint64 `json:",omitempty"`
	Events    map[string]uint64 `json:",omitempty"`
	Archive   string            `json:",omitempty"`
	Merchants map[string]string
	Orders    map[string]Order15
	Mandates  map[string]Mandate15
}

func (m Item5) lanes15(n int) []int {
	// Every committee signs multi-account operations, including implicit refund destinations.
	if m.Pay != nil || m.P2P != nil {
		ids := make([]int, n)
		for i := range ids {
			ids[i] = i
		}
		return ids
	}
	return []int{lane11(m.Transfer.From, n), lane11(m.Transfer.To, n)}
}
func (p Action15) domain(net string) string {
	p.Votes = nil
	return "MSL15/" + hash([]any{net, p})
}
func (s Snapshot5) review15(m Item5) bool {
	votes := m.Pay.Votes
	if len(votes) < quor(len(s.Members)) || len(votes) > len(s.Members) || len(s.Members) == 0 {
		return false
	}
	keys := map[string]Founder{}
	for _, f := range s.Members {
		keys[string(f.Admin)] = f
	}
	msg := enc([]any{"MSL15/review", s.Network, s.Version, m.Pay.domain(s.Network), *m.Transfer})
	for _, v := range votes {
		f, ok := keys[string(v.Key)]
		if !ok || !f.auth(msg, v.Signature) {
			return false
		}
		delete(keys, string(v.Key))
	}
	return true
}
func (s Snapshot5) pay15(m Item5, h int64) (Snapshot5, error) {
	old := s
	if m.Pay == nil || s.Network != network15 || s.Plan == nil || m.Transfer == nil || m.Change != nil || m.Pulse != nil || m.Budget != nil || m.Enroll != "" || m.Bind != "" || m.Release != "" || m.CoSig != "" || len(m.CoKey) != 0 {
		return old, denied
	}
	a, t := *m.Pay, *m.Transfer
	x := a.Terms
	merchant, actor := x.Merchant, t.From
	ac := account(s.Ledger, actor)
	fee, ok := money(t.Fee)
	if s.managed22(actor) || !ok || fee < 100 || fee > 1000000 || fee > 100000 && s.Capacity == nil || t.Fee != s.Ledger.Fee || len(actor) != 45 || actor == governanceAddress || t.To != merchant || t.Value != fmt.Sprint(x.Amount) || t.Nonce == nil || ac.Nonce == nil || *t.Nonce != *ac.Nonce || *t.Nonce >= maxNonce || x.Amount >= large6 || len(x.Split) > 8 {
		return old, denied
	}
	if _, ok := public(actor); !ok || !hybridOK(a.domain(s.Network), t) {
		return old, denied
	}
	b := Book15{Merchants: map[string]string{}, Orders: map[string]Order15{}, Mandates: map[string]Mandate15{}}
	if s.Pay != nil {
		b = *s.Pay
		b.Merchants = maps.Clone(b.Merchants)
		b.Orders = maps.Clone(b.Orders)
		b.Mandates = maps.Clone(b.Mandates)
	}
	s.Pay = &b
	s.Ledger.Accounts = maps.Clone(s.Ledger.Accounts)
	s.Ledger.cache = nil
	s.Limits = maps.Clone(s.Limits)
	if s.Limits == nil {
		s.Limits = map[string]light6.Limit{}
	}
	debit := func(id string, v uint64) bool {
		l := s.Limits[id]
		if s.managed22(id) || l.Guardian != "" || l.Pending != "" || v >= large6 {
			return false
		}
		c := account(s.Ledger, id)
		bal, ok := money(c.Balance)
		if !ok || bal < v || !s.spend6(Transfer{From: id, Value: fmt.Sprint(v)}) {
			return false
		}
		c.Balance = fmt.Sprint(bal - v)
		s.Ledger.Accounts[id] = c
		return true
	}
	key := merchant + "/" + x.ID
	o, exists := b.Orders[key]
	state := b.Merchants[merchant]
	same := exists && hash(o.Terms) == hash(x)
	if a.Kind != "verify" && a.Kind != "freeze" && a.Kind != "unfreeze" && len(a.Votes) > 0 {
		return old, denied
	}
	if a.Kind != "mandate" && (a.Count != 0 || a.Interval != 0) || a.Kind != "charge" && a.Mandate != "" {
		return old, denied
	}
	if s.Eco.Emergency && a.Kind != "revoke" && a.Kind != "expire" && a.Kind != "freeze" {
		return old, denied
	}
	// The merchant deposits one fee at creation. A fee change requires cancellation or expiry.
	if a.Kind == "pay" && same && x.Sponsor {
		if o.Reserve != fee {
			return old, denied
		}
		o.Reserve = 0
	} else if !debit(actor, fee) {
		return old, denied
	}
	s.Ledger.Burn += fee
	ac = account(s.Ledger, actor)
	n := *t.Nonce + 1
	ac.Nonce = &n
	s.Ledger.Accounts[actor] = ac
	if !id15.MatchString(x.ID) || !b.sequence211(a, h) {
		return old, denied
	}
	switch a.Kind {
	case "register", "verify", "freeze", "unfreeze":
		if x.Amount != 0 || x.Payer != "" || len(x.Split) != 0 || x.Sponsor || x.HoldUntil != 0 || x.Expiry < h {
			return old, denied
		}
		if a.Kind == "register" {
			if actor != merchant || state != "" || len(b.Merchants) >= 1024 {
				return old, denied
			}
			b.Merchants[merchant] = "pending"
		} else {
			if state == "" || !s.review15(m) {
				return old, denied
			}
			switch a.Kind {
			case "verify":
				if state != "pending" {
					return old, denied
				}
				b.Merchants[merchant] = "verified"
			case "freeze":
				if state != "verified" {
					return old, denied
				}
				b.Merchants[merchant] = "frozen"
			case "unfreeze":
				if state != "frozen" {
					return old, denied
				}
				b.Merchants[merchant] = "verified"
			}
		}
		return s, nil
	case "mandate", "revoke":
		d, found := b.Mandates[key]
		if actor != x.Payer || actor == merchant || x.Sponsor || len(x.Split) > 0 || x.HoldUntil != 0 {
			return old, denied
		}
		if a.Kind == "revoke" {
			if !found || hash(d.Terms) != hash(x) || d.Left == 0 {
				return old, denied
			}
			d.Left = 0
		} else {
			if found || len(b.Mandates) >= 1024 || state != "verified" || x.Amount == 0 || a.Interval < 1 || a.Interval > 1000000 || a.Count < 1 || a.Count > 120 || x.Expiry <= h || x.Expiry-h > 10000000 {
				return old, denied
			}
			d = Mandate15{x, h, a.Interval, a.Count}
		}
		b.Mandates[key] = d
		return s, nil
	case "create":
		if actor != merchant || state != "verified" || exists || len(b.Orders) >= 8192 || x.Amount == 0 || x.Expiry <= h || x.Expiry-h > 100000 || x.HoldUntil != 0 && (x.HoldUntil <= x.Expiry || x.HoldUntil-x.Expiry > 100000) || x.Payer == merchant || len(x.Payer) != 45 {
			return old, denied
		}
		if _, ok := public(x.Payer); !ok {
			return old, denied
		}
		var sum uint64
		for id, v := range x.Split {
			if id == merchant || id == x.Payer || b.Merchants[id] != "verified" || v == 0 || v >= x.Amount {
				return old, denied
			}
			sum += v
		}
		if sum >= x.Amount {
			return old, denied
		}
		o = Order15{Terms: x, Status: "open"}
		if x.Sponsor {
			if !debit(actor, fee) {
				return old, denied
			}
			o.Reserve = fee
		}
	case "pay", "charge", "release":
		if !same || state != "verified" {
			return old, denied
		}
		if a.Kind == "release" {
			if actor != x.Payer || o.Status != "held" || h >= x.HoldUntil {
				return old, denied
			}
		} else {
			if o.Status != "open" || h >= x.Expiry {
				return old, denied
			}
			if a.Kind == "charge" {
				k := merchant + "/" + a.Mandate
				d := b.Mandates[k]
				if !id15.MatchString(a.Mandate) || actor != merchant || x.Sponsor || x.HoldUntil != 0 || len(x.Split) > 0 || d.Left == 0 || d.Terms.Payer != x.Payer || d.Terms.Amount < x.Amount || h < d.Next || h >= d.Terms.Expiry {
					return old, denied
				}
				d.Next = h + d.Interval
				d.Left--
				b.Mandates[k] = d
			} else if actor != x.Payer {
				return old, denied
			}
			if !debit(x.Payer, x.Amount) {
				return old, denied
			}
			if x.HoldUntil != 0 {
				o.Status = "held"
				break
			}
		}
		var sum uint64
		for id, v := range x.Split {
			if b.Merchants[id] != "verified" {
				return old, denied
			}
			sum += v
			s.credit8(id, v)
		}
		rest := uint64(C.msl_remainder15(C.uint64_t(x.Amount), C.uint64_t(sum)))
		if rest == 0 {
			return old, denied
		}
		s.credit8(merchant, rest)
		o.Status = "settled"
	case "refund":
		// Full merchant-funded refund, including any previously distributed shares.
		if !same || x.CloseAt > 0 && h >= x.CloseAt || actor != merchant || o.Status != "settled" || state != "verified" || !debit(actor, x.Amount) {
			return old, denied
		}
		s.credit8(x.Payer, x.Amount)
		o.Refunded = x.Amount
		o.Status = "refunded"
	case "expire":
		if !same || actor != x.Payer && actor != merchant {
			return old, denied
		}
		if o.Status == "held" && h >= x.HoldUntil {
			s.credit8(x.Payer, x.Amount)
		} else if o.Status == "open" && (h >= x.Expiry || actor == merchant) {
			s.credit8(merchant, o.Reserve)
			o.Reserve = 0
		} else {
			return old, denied
		}
		o.Status = "cancelled"
	default:
		return old, denied
	}
	o.Height = h
	o.Receipt = hash([]any{s.Network, h, a.domain(s.Network), t.From, *t.Nonce, o.Status})
	b.Orders[key] = o
	return s, nil
}
