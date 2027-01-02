package main

// #include <stdint.h>
// extern uint32_t msl_tier22(uint64_t);
import "C"

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"msl.local/executor/light6"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

const day22 = 86400

var alias22 = regexp.MustCompile(`^[a-z][a-z0-9_]{3,23}@msl$`)
var ref22 = regexp.MustCompile(`^[0-9]{1,16}$`)

type Action22 struct {
	Kind, Name, Ref, Guardian, Backup string
	Expiry, At, Every, Count          int64
	Votes                             []Ballot5
}
type Job22 struct {
	Kind, To, Status               string
	Amount, Fee                    uint64
	At, Until, Every, Left, Height int64
}
type Profile22 struct {
	Name, Number, Device, Guardian, Backup, Next string
	RecoverAt, HoldUntil                         int64
	Frozen                                       bool
	Jobs                                         map[string]Job22
}
type People22 struct {
	Names    map[string]string
	Profiles map[string]Profile22
}

func (s Snapshot5) profile22(id string) Profile22 {
	if s.People != nil {
		if p, ok := s.People.Profiles[id]; ok {
			return p
		}
	}
	return Profile22{Device: id}
}
func (s Snapshot5) managed22(id string) bool {
	p := s.profile22(id)
	return p.Guardian != "" || p.Device != id || p.Frozen
}
func p5id22(id string) bool {
	_, ok := public(id)
	return ok && len(id) == 45 && strings.HasPrefix(id, "p5")
}
func (p Profile22) copy22() Profile22 {
	p.Jobs = maps.Clone(p.Jobs)
	if p.Jobs == nil {
		p.Jobs = map[string]Job22{}
	}
	return p
}
func (s *Snapshot5) clone22() {
	b := People22{Names: map[string]string{}, Profiles: map[string]Profile22{}}
	if s.People != nil {
		b = *s.People
		b.Profiles = maps.Clone(b.Profiles)
	}
	s.People = &b
	s.Ledger.cache = nil
	s.Ledger.Accounts = maps.Clone(s.Ledger.Accounts)
	s.Limits = maps.Clone(s.Limits)
	if s.Limits == nil {
		s.Limits = map[string]light6.Limit{}
	}
}
func (a Action22) message(net string, t Transfer) []byte {
	return enc([]any{"MSL22", net, a.Kind, t.From, t.To, t.Value, t.Fee, *t.Nonce, a.Name, a.Ref, a.Guardian, a.Backup, a.Expiry, a.At, a.Every, a.Count})
}
func idKey22(key []byte) string { h := sha256.Sum256(key); return "p5" + b64(h[:]) }
func (a Action22) signatures(net string, t Transfer) (map[string]bool, bool) {
	if len(a.Votes) > 2 || len(t.PQ)+len(t.Proof) > 0 {
		return nil, false
	}
	msg := a.message(net, t)
	keys := map[string]bool{}
	add := func(key []byte, sig string) bool {
		id := idKey22(key)
		if keys[id] || len(key) != 65 || !deviceSig(id, key, sig, msg) {
			return false
		}
		keys[id] = true
		return true
	}
	if !add(t.Ed, t.Signature) {
		return nil, false
	}
	for _, v := range a.Votes {
		if !add(v.Key, hex.EncodeToString(v.Signature)) {
			return nil, false
		}
	}
	return keys, true
}
func (s *Snapshot5) debit22(id string, value, fee, limit uint64) bool {
	a := account(s.Ledger, id)
	balance, ok := money(a.Balance)
	l := s.Limits[id]
	if s.Day > l.Day {
		l.Day = s.Day
		l.Used = 0
	}
	if !ok || l.Guardian != "" || l.Pending != "" || value > limit || value > 0 && l.Used > limit-value || balance < value+fee {
		return false
	}
	l.Used += value
	s.Limits[id] = l
	a.Balance = fmt.Sprint(balance - value - fee)
	s.Ledger.Accounts[id] = a
	s.Ledger.Burn += fee
	return true
}
func (s *Snapshot5) receipt22(h int64, from, to string, amount, fee uint64, ref string) {
	s.credit8(to, amount)
	p := Payment5{Height: h, From: from, To: to, Amount: fmt.Sprint(amount), Fee: fmt.Sprint(fee)}
	p.ID = hash([]any{"MSL22/receipt", s.Network, p, ref})
	s.History = append(slices.Clone(s.History[max(0, len(s.History)-999):]), p)
}

// The legacy deployment remains compatible. New unified networks must opt in
// through the committed, quorum-approved policy; a process flag or client
// request cannot enable a consensus feature. Only the tested basic wallet
// identity/payment operations are enabled by this opt-in.
func (s Snapshot5) wallet22Active() bool {
	return s.Plan != nil && (s.Network == network15 || s.poLive() && s.PoES.Policy.Wallet22)
}
func (s Snapshot5) wallet22Kind(kind string) bool {
	return s.wallet22Active() && (s.Network == network15 || kind == "register" || kind == "pay")
}
func (s Snapshot5) apply22(m Item5, h int64) (Snapshot5, error) {
	old := s
	if m.P2P == nil || !s.wallet22Kind(m.P2P.Kind) || m.Transfer == nil || m.Pay != nil || m.Change != nil || m.Budget != nil || m.Pulse != nil || m.Enroll != "" || m.Bind != "" || m.CoSig != "" || m.Release != "" || len(m.CoKey) > 0 {
		return old, denied
	}
	a, t := *m.P2P, *m.Transfer
	from, to, now := t.From, t.To, s.Reg.Now
	ac := account(s.Ledger, from)
	v, ok := money(t.Value)
	fee, fok := money(t.Fee)
	if !ok || !fok || v > 10000*unit8 || t.Fee != s.Ledger.Fee || fee < 100 || fee > 1000000 || fee > 100000 && s.Capacity == nil || !p5id22(from) || !p5id22(to) || from == governanceAddress || t.Nonce == nil || ac.Nonce == nil || *t.Nonce != *ac.Nonce || *t.Nonce >= maxNonce || now < 1 || a.Expiry <= now || a.Expiry-now > day22 || a.Ref != "" && !ref22.MatchString(a.Ref) {
		return old, denied
	}
	if a.Kind != "enroll" && (a.Guardian != "" || a.Backup != "") || a.Kind != "schedule" && (a.Count != 0 || a.Every != 0) || a.Kind != "schedule" && a.Kind != "hold" && a.Kind != "request" && a.At != 0 {
		return old, denied
	}
	if a.Kind != "register" && a.Name != "" && (s.People == nil || s.People.Names[a.Name] != to) {
		return old, denied
	}
	keys, valid := a.signatures(s.Network, t)
	if !valid {
		return old, denied
	}
	p := s.profile22(from).copy22()
	quorum := 0
	for _, id := range []string{p.Device, p.Guardian, p.Backup} {
		if keys[id] {
			quorum++
		}
	}
	switch a.Kind {
	case "recover", "abort", "unfreeze":
		if quorum < 2 {
			return old, denied
		}
	case "rotate":
		if !keys[p.Next] {
			return old, denied
		}
	case "freeze":
		if quorum < 1 {
			return old, denied
		}
	default:
		if !keys[p.Device] || p.Frozen || now < p.HoldUntil || s.Eco.Emergency {
			return old, denied
		}
	}
	if s.People != nil && len(s.People.Profiles) >= 4096 {
		if _, found := s.People.Profiles[from]; !found {
			return old, denied
		}
	}
	s.clone22()
	seq := fmt.Sprint(*t.Nonce)
	if !s.debit22(from, 0, fee, daily6) {
		return old, denied
	}
	ac = s.Ledger.Accounts[from]
	n := *t.Nonce + 1
	ac.Nonce = &n
	s.Ledger.Accounts[from] = ac
	tier := int(C.msl_tier22(C.uint64_t(v)))
	switch a.Kind {
	case "register":
		if from != to || v != 0 || p.Name != "" || !alias22.MatchString(a.Name) || s.People.Names[a.Name] != "" {
			return old, denied
		}
		p.Name = a.Name
		p.Number = fmt.Sprint(100000001 + len(s.People.Names)/2)
		s.People.Names = maps.Clone(s.People.Names)
		s.People.Names[p.Name] = from
		s.People.Names[p.Number] = from
	case "enroll":
		if from != to || v != 0 || p.Guardian != "" || a.Guardian == a.Backup || a.Guardian == from || a.Backup == from || !keys[a.Guardian] || !keys[a.Backup] || len(p.Jobs) != 0 {
			return old, denied
		}
		p.Guardian = a.Guardian
		p.Backup = a.Backup
	case "freeze":
		if v != 0 || to != from || p.Guardian == "" || p.Frozen {
			return old, denied
		}
		p.Frozen = true
	case "unfreeze":
		if v != 0 || to != from || !p.Frozen || p.Next != "" {
			return old, denied
		}
		p.Frozen = false
	case "recover":
		if v != 0 || p.Next != "" || !keys[to] || to == p.Device || to == p.Guardian || to == p.Backup || to == from {
			return old, denied
		}
		p.Next = to
		p.Frozen = true
		p.RecoverAt = now + 2*day22
	case "abort":
		if v != 0 || from != to || p.Next == "" {
			return old, denied
		}
		p.Next = ""
		p.RecoverAt = 0
		p.Frozen = true
	case "rotate":
		if v != 0 || p.Next == "" || to != p.Next || now < p.RecoverAt {
			return old, denied
		}
		p.Device = p.Next
		p.Next = ""
		p.Frozen = false
		p.RecoverAt = 0
		p.HoldUntil = now + day22
		for id, j := range p.Jobs {
			if j.Kind != "hold" {
				delete(p.Jobs, id)
			}
		}
	case "request":
		if v == 0 || tier >= 2 || a.At <= now || a.At-now > day22 || a.Ref != "" {
			return old, denied
		}
		p.Jobs[seq] = Job22{Kind: "request", To: to, Amount: v, Until: a.At, Status: "open"}
	case "schedule":
		if v == 0 || tier >= 2 || to == from || a.At <= now || a.At-now > 365*day22 || a.Count < 1 || a.Count > 120 || a.Count > 1 && a.Every < 60 || a.Every < 0 || a.Every > 365*day22 || a.Ref != "" || p.Guardian != "" && !keys[p.Guardian] {
			return old, denied
		}
		p.Jobs[seq] = Job22{Kind: "schedule", To: to, Amount: v, Fee: fee, At: a.At, Every: a.Every, Left: a.Count, Status: "scheduled"}
	case "cancel":
		j, found := p.Jobs[a.Ref]
		if !found || v != 0 || to != from || j.Kind == "hold" {
			return old, denied
		}
		delete(p.Jobs, a.Ref)
	case "notice":
		if tier < 2 || to == from || a.Ref != "" || !keys[p.Guardian] || tier >= 3 && !keys[p.Backup] {
			return old, denied
		}
		delay := int64(0)
		if tier == 3 {
			delay = 3600
		}
		if tier == 4 {
			delay = day22
		}
		p.Jobs[seq] = Job22{Kind: "notice", To: to, Amount: v, At: now + delay, Height: h + 30, Until: now + delay + day22, Status: "waiting"}
	case "pay", "hold", "invoice", "india-uae":
		if from == to || v == 0 {
			return old, denied
		}
		if a.Kind == "india-uae" && (v < unit8 || v > 24*unit8 || v%10000 != 0) {
			return old, denied
		}
		limit := uint64(daily6)
		if tier >= 2 {
			j := p.Jobs[a.Ref]
			if a.Kind != "pay" && a.Kind != "hold" || j.Kind != "notice" || j.To != to || j.Amount != v || h < j.Height || now < j.At || now >= j.Until || !keys[p.Guardian] || tier >= 3 && !keys[p.Backup] {
				return old, denied
			}
			if tier >= 3 {
				limit = 10000 * unit8
			}
			delete(p.Jobs, a.Ref)
		} else if a.Kind == "invoice" {
			q := s.profile22(to).copy22()
			j := q.Jobs[a.Ref]
			if j.Kind != "request" || j.Amount != v || now >= j.Until || j.To != to && j.To != from {
				return old, denied
			}
			delete(q.Jobs, a.Ref)
			s.People.Profiles[to] = q
		} else if a.Ref != "" {
			return old, denied
		}
		if !s.debit22(from, v, 0, limit) {
			return old, denied
		}
		if a.Kind == "hold" {
			if a.At <= now || a.At-now > 30*day22 {
				return old, denied
			}
			p.Jobs[seq] = Job22{Kind: "hold", To: to, Amount: v, Until: a.At, Status: "held"}
		} else {
			s.receipt22(h, from, to, v, fee, seq)
		}
	case "accept":
		q := s.profile22(to).copy22()
		j := q.Jobs[a.Ref]
		if v != 0 || from == to || j.Kind != "hold" || j.To != from || j.Status != "held" || now >= j.Until {
			return old, denied
		}
		j.Status = "accepted"
		q.Jobs[a.Ref] = j
		s.People.Profiles[to] = q
	case "release":
		j := p.Jobs[a.Ref]
		if j.Kind != "hold" || j.To != to || v != j.Amount || now >= j.Until || j.Status != "accepted" || tier >= 2 && !keys[p.Guardian] || tier >= 3 && !keys[p.Backup] {
			return old, denied
		}
		s.receipt22(h, from, to, v, fee, seq)
		delete(p.Jobs, a.Ref)
	default:
		return old, denied
	}
	if len(p.Jobs) > 12 {
		return old, denied
	}
	s.People.Profiles[from] = p
	return s, nil
}

// Run after user actions. Cancellation in the due block wins. Consensus time
// and sorted keys keep execution identical at every replica.
func (s *Snapshot5) tick22(h int64) {
	if s.People == nil {
		return
	}
	now := s.Reg.Now
	copied := false
	for _, id := range slices.Sorted(maps.Keys(s.People.Profiles)) {
		p := s.People.Profiles[id]
		changed := false
		for _, k := range slices.Sorted(maps.Keys(p.Jobs)) {
			j := p.Jobs[k]
			if j.Kind == "schedule" {
				if now < j.At || j.Status != "scheduled" {
					continue
				}
			} else if now < j.Until {
				continue
			}
			if !copied {
				s.clone22()
				copied = true
			}
			if !changed {
				p = p.copy22()
				changed = true
			}
			delete(p.Jobs, k)
			switch j.Kind {
			case "hold":
				s.credit8(id, j.Amount)
			case "schedule":
				if now-j.At > 300 || p.Frozen || now < p.HoldUntil || s.Eco.Emergency || fmt.Sprint(j.Fee) != s.Ledger.Fee || !s.debit22(id, j.Amount, j.Fee, daily6) {
					j.Status = "failed"
					p.Jobs[k] = j
					continue
				}
				s.receipt22(h, id, j.To, j.Amount, j.Fee, "scheduled/"+k)
				j.Left--
				if j.Left > 0 {
					j.At = now + j.Every
					p.Jobs[k] = j
				}
			}
		}
		if changed {
			s.People.Profiles[id] = p
		}
	}
}

func (s Snapshot5) risk22(id, to string) map[string]any {
	var count, top, reverse int
	for _, p := range s.History {
		if p.From == id {
			count++
			if p.To == to {
				top++
			}
		}
		if p.From == to && p.To == id {
			reverse++
		}
	}
	score := modelScore81(min(reverse, top), top, count+reverse)
	return map[string]any{"sample": count + reverse, "score": score, "review": score >= 50, "synthetic": true}
}
func (a *App5) http22(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/v22/") {
		return false
	}
	s := a.view11()
	q := r.URL.Query()
	id := q.Get("id")
	if s.Network != network15 && (!s.wallet22Active() || r.URL.Path != "/v22/resolve" && r.URL.Path != "/v22/risk") {
		w.WriteHeader(404)
		return true
	}
	switch r.URL.Path {
	case "/v22/resolve":
		if s.People == nil || s.People.Names[id] == "" {
			w.WriteHeader(404)
		} else {
			w.Write(enc(map[string]string{"address": s.People.Names[id], "network": s.Network}))
		}
	case "/v22/risk":
		if !p5id22(id) || !p5id22(q.Get("to")) {
			w.WriteHeader(400)
		} else {
			w.Write(enc(s.risk22(id, q.Get("to"))))
		}
	case "/v22/quote":
		v, ok := money(q.Get("amount"))
		if !ok || v < unit8 || v > 24*unit8 || v%10000 != 0 {
			w.WriteHeader(400)
		} else {
			gross := v / 10000
			w.Write(enc(map[string]any{"sandbox": true, "INRPaise": gross, "AEDFils": (gross - (gross+99)/100) / 25}))
		}
	default:
		w.WriteHeader(404)
	}
	return true
}
